"""Authentication and session management learning lab.

Run with: python server.py
Then open http://127.0.0.1:8000

This intentionally uses only Python's standard library. It is a local teaching
demo, not a production authentication service.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).parent
DB_PATH = ROOT / "lab.sqlite3"
HOST = "127.0.0.1"
PORT = 8000
SESSION_TTL = 120
TOKEN_TTL = 120
TOKEN_KEY = b""
COOKIE_NAME = "lab_session"


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db() as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL, created_at INTEGER NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS sessions (id_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, FOREIGN KEY(user_id) REFERENCES users(id))")
        conn.execute("INSERT OR IGNORE INTO app_secrets(name,value) VALUES('token_key',?)", (secrets.token_bytes(32).hex(),))


def load_secrets():
    global TOKEN_KEY
    with db() as conn:
        values = {r["name"]: r["value"] for r in conn.execute("SELECT name,value FROM app_secrets")}
    TOKEN_KEY = bytes.fromhex(values["token_key"])


def password_hash(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 240_000).hex()


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def issue_token(user_id: int, username: str, now: int) -> tuple[str, int]:
    expires = now + TOKEN_TTL
    payload = b64url(json.dumps({"sub": user_id, "name": username, "iat": now, "exp": expires}, separators=(",", ":")).encode())
    signature = b64url(hmac.new(TOKEN_KEY, payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{signature}", expires


def read_token(token: str, now: int):
    try:
        payload, signature = token.split(".", 1)
        expected = b64url(hmac.new(TOKEN_KEY, payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected):
            return None, "Signature check failed"
        raw = payload + "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(raw))
        if int(claims["exp"]) <= now:
            return None, "Token has expired"
        return claims, None
    except Exception:
        return None, "Token is malformed"


class Handler(BaseHTTPRequestHandler):
    server_version = "AuthLearningLab/1.0"

    def log_message(self, fmt, *args):
        pass

    def send_json(self, status, data, headers=None):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        try:
            length = min(int(self.headers.get("Content-Length", 0)), 10000)
            return json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return {}

    def cookies(self):
        jar = SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except Exception:
            pass
        return jar

    def auth(self, mode):
        now = int(time.time())
        if mode == "token":
            header = self.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return None, {"state": "missing", "message": "No bearer token was sent."}
            claims, error = read_token(header[7:], now)
            if error:
                return None, {"state": "invalid", "message": error}
            with db() as conn:
                user = conn.execute("SELECT id, username FROM users WHERE id=?", (claims["sub"],)).fetchone()
            return (dict(user) if user else None), {"state": "valid", "message": "Signature and expiry verified; user loaded from subject."}
        jar = self.cookies()
        if COOKIE_NAME not in jar:
            return None, {"state": "missing", "message": "No session cookie was sent."}
        sid = jar[COOKIE_NAME].value
        sid_hash = hashlib.sha256(sid.encode()).hexdigest()
        with db() as conn:
            row = conn.execute("SELECT u.id, u.username, s.created_at, s.expires_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id_hash=?", (sid_hash,)).fetchone()
            if row and row["expires_at"] <= now:
                conn.execute("DELETE FROM sessions WHERE id_hash=?", (sid_hash,))
                row = None
                return None, {"state": "expired", "message": "Session expired; the server removed its record."}
        if not row:
            return None, {"state": "invalid", "message": "Session ID did not match a live server-side record."}
        return dict(row), {"state": "valid", "message": "Cookie ID hashed and matched a live server-side session."}

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/state":
            mode = self.headers.get("X-Auth-Mode", "session")
            user, check = self.auth(mode)
            self.send_json(200, {"user": user, "check": check, "mode": mode, "ttl": SESSION_TTL if mode == "session" else TOKEN_TTL})
        elif path == "/api/inspect":
            jar = self.cookies()
            sid = jar[COOKIE_NAME].value if COOKIE_NAME in jar else None
            now = int(time.time())
            with db() as conn:
                conn.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
                rows = conn.execute("SELECT s.id_hash, u.username, s.created_at, s.expires_at FROM sessions s JOIN users u ON u.id=s.user_id ORDER BY s.created_at DESC LIMIT 8").fetchall()
            self.send_json(200, {"sessions": [{"id_hash": r["id_hash"], "username": r["username"], "created_at": r["created_at"], "expires_at": r["expires_at"], "mine": bool(sid and hmac.compare_digest(r["id_hash"], hashlib.sha256(sid.encode()).hexdigest()))} for r in rows]})
        elif path == "/api/health":
            self.send_json(200, {"ok": True})
        else:
            target = ROOT / "index.html" if path == "/" else ROOT / path.lstrip("/")
            if not target.is_file() or ROOT.resolve() not in target.resolve().parents:
                self.send_error(404)
                return
            content_type = "text/html; charset=utf-8" if target.suffix == ".html" else "text/css; charset=utf-8" if target.suffix == ".css" else "text/javascript; charset=utf-8"
            body = target.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def do_POST(self):
        path = urlparse(self.path).path
        data = self.body()
        if path == "/api/signup":
            username, password = str(data.get("username", "")).strip(), str(data.get("password", ""))
            if not 3 <= len(username) <= 32 or len(password) < 8:
                self.send_json(400, {"error": "Use a username of 3–32 characters and a password of at least 8 characters."})
                return
            salt = secrets.token_bytes(16)
            try:
                with db() as conn:
                    conn.execute("INSERT INTO users(username,salt,password_hash,created_at) VALUES(?,?,?,?)", (username, salt.hex(), password_hash(password, salt), int(time.time())))
            except sqlite3.IntegrityError:
                self.send_json(409, {"error": "That username already exists."})
                return
            self.send_json(201, {"message": "Account created. Now sign in to see authentication in action."})
        elif path == "/api/login":
            username, password = str(data.get("username", "")).strip(), str(data.get("password", ""))
            with db() as conn:
                user = conn.execute("SELECT id, username, salt, password_hash FROM users WHERE username=?", (username,)).fetchone()
            if not user or not hmac.compare_digest(password_hash(password, bytes.fromhex(user["salt"])), user["password_hash"]):
                self.send_json(401, {"error": "Username or password did not match."})
                return
            now = int(time.time())
            mode = data.get("mode", "session")
            if mode == "token":
                token, expires = issue_token(user["id"], user["username"], now)
                self.send_json(200, {"user": {"id": user["id"], "username": user["username"]}, "token": token, "expires_at": expires, "events": ["Received username and password over local HTTP", "Loaded account and salt from SQLite", "Derived PBKDF2-HMAC-SHA256 hash (240,000 rounds)", "Compared hashes with constant-time comparison", "Signed token claims with server HMAC key", "Returned bearer token to this browser"]})
            else:
                sid = secrets.token_urlsafe(32)
                expires = now + SESSION_TTL
                with db() as conn:
                    conn.execute("INSERT INTO sessions(id_hash,user_id,created_at,expires_at) VALUES(?,?,?,?)", (hashlib.sha256(sid.encode()).hexdigest(), user["id"], now, expires))
                self.send_json(200, {"user": {"id": user["id"], "username": user["username"]}, "expires_at": expires, "events": ["Received username and password over local HTTP", "Loaded account and salt from SQLite", "Derived PBKDF2-HMAC-SHA256 hash (240,000 rounds)", "Compared hashes with constant-time comparison", "Generated 256-bit random session ID", "Stored only its SHA-256 hash with the user and expiry", "Set an HttpOnly, SameSite=Lax cookie"]}, {"Set-Cookie": f"{COOKIE_NAME}={sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL}"})
        elif path == "/api/logout":
            mode = data.get("mode", "session")
            if mode == "token":
                self.send_json(200, {"message": "A self-contained signed token cannot be revoked here; clear it in the browser. It remains valid until expiry."})
            else:
                jar = self.cookies()
                if COOKIE_NAME in jar:
                    sid_hash = hashlib.sha256(jar[COOKIE_NAME].value.encode()).hexdigest()
                    with db() as conn:
                        conn.execute("DELETE FROM sessions WHERE id_hash=?", (sid_hash,))
                self.send_json(200, {"message": "Server-side session record deleted."}, {"Set-Cookie": f"{COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"})
        elif path == "/api/expire":
            jar = self.cookies()
            if COOKIE_NAME in jar:
                sid_hash = hashlib.sha256(jar[COOKIE_NAME].value.encode()).hexdigest()
                with db() as conn:
                    conn.execute("UPDATE sessions SET expires_at=? WHERE id_hash=?", (int(time.time()) - 1, sid_hash))
            self.send_json(200, {"message": "The current server session was marked expired for this lesson."})
        else:
            self.send_error(404)


if __name__ == "__main__":
    init_db()
    load_secrets()
    print(f"Authentication Learning Lab: http://{HOST}:{PORT}")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()

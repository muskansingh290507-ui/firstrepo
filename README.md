# Auth Lab: Authentication & Session Management

A small, interactive learning project for seeing how authentication works inside a request. It includes a working signup/login backend, an inspectable server-side session, and a signed bearer-token comparison.

## Run it

1. Install Python 3.10 or newer.
2. From this directory, run `python server.py`.
3. Open <http://127.0.0.1:8000>.
4. Create a throwaway account (username 3–32 characters, password at least 8 characters), then sign in.

The project uses only Python's standard library. `lab.sqlite3` is created beside `server.py` and holds demo users, hashed session IDs, and local signing secrets. Remove that file to reset the server's stored demo data. The **Reset lab** button clears this browser's session/token state.

## What to explore

- **Server session:** the server salts and hashes the password with PBKDF2-HMAC-SHA256, creates a cryptographically random 256-bit session ID, sends it in an `HttpOnly`/`SameSite` cookie, and stores only its SHA-256 digest with the user and expiry. Each request hashes the cookie ID and looks up a live record. Sign-out deletes the record; the inspector's expiry control marks it expired immediately.
- **Signed token:** the server returns a compact teaching token with claims and an HMAC-SHA256 signature. The browser keeps it in `sessionStorage`; requests send it as a bearer token. The server verifies the signature and expiration. This demo does not maintain a revocation list, so sign-out clears the browser copy while an already copied token remains valid until expiry.
- **Request timeline:** the flow diagram and event list show the login work in sequence. The inspector shows the server-side record for cookie sessions or the browser-held token properties for token mode.

## Keep the scope clear

This is a local teaching lab, not a production authentication service. It binds to `127.0.0.1` and uses plain local HTTP, so do not expose it to a network or enter a real password. The cookie's `Secure` flag is absent because the local server uses HTTP. The token is a small HMAC example, not a standards-compliant JWT. Production systems need HTTPS, established password-hashing libraries and operational key management, CSRF protections appropriate to their design, rate limits, recovery flows, and careful deployment settings.

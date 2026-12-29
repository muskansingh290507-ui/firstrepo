//changes made on github
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
let mode = 'session';
let authTab = 'login';
let currentUser = null;
let token = sessionStorage.getItem('authlab_token') || '';
let tokenExpires = Number(sessionStorage.getItem('authlab_token_expires') || 0);
const flowCaptions = {
  session: ['Your password is checked once. A proof of identity is used on the requests that follow.', 'The browser sends your username and password to begin the conversation.', 'The server loads the saved salt and checks a deliberately slow password hash.', 'A random ID points to a server record. Only a hash of that ID is stored there.', 'The browser sends the cookie on later requests; the server looks up and checks its expiry.'],
  token: ['Your password is checked once. A signed token carries proof on later requests.', 'The browser sends your username and password to begin the conversation.', 'The server checks the saved password hash, then signs a small set of claims.', 'The browser keeps a bearer token. The demo has no server-side token record.', 'The server verifies the signature and expiry before trusting the token claims.']
};

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body) headers['Content-Type'] = 'application/json';
  if (mode === 'token' && token && path.startsWith('/api/state')) headers.Authorization = `Bearer ${token}`;
  if (path.startsWith('/api/state')) headers['X-Auth-Mode'] = mode;
  const res = await fetch(path, { ...options, headers });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || data.message || 'Request failed');
  return data;
}
function toast(message) { const el = $('#toast'); el.textContent = message; el.classList.add('show'); setTimeout(() => el.classList.remove('show'), 2600); }
function setMode(next) {
  mode = next;
  $$('.mechanism-card').forEach(el => el.classList.toggle('selected', el.dataset.mode === mode));
  if (mode === 'session') {
    $('#conceptTitle').textContent = 'The browser holds an ID. The server holds the session.';
    $('#conceptText').textContent = 'A random cookie is the key to a record on the server. The browser never gets the account password back.';
    $('.concept-illustration').innerHTML = '<div class="concept-box"><span>Browser cookie</span><b>opaque ID</b></div><span class="concept-arrow">⟷</span><div class="concept-box"><span>Server record</span><b>user + expiry</b></div>';
    $('#flow').innerHTML = '<div class="flow-node" data-step="0"><span class="node-icon person">♙</span><span class="node-title">You</span><small>credentials</small></div><div class="flow-line"><span></span></div><div class="flow-node" data-step="1"><span class="node-icon browser">▱</span><span class="node-title">Browser</span><small>sends request</small></div><div class="flow-line"><span></span></div><div class="flow-node" data-step="2"><span class="node-icon server">▣</span><span class="node-title">Server</span><small>checks password</small></div><div class="flow-line"><span></span></div><div class="flow-node" data-step="3"><span class="node-icon database">▤</span><span class="node-title">Session store</span><small>remembers you</small></div><div class="flow-line"><span></span></div><div class="flow-node" data-step="4"><span class="node-icon check">✓</span><span class="node-title">Signed in</span><small>request approved</small></div>';
  } else {
    $('#conceptTitle').textContent = 'The browser holds the token. The server holds the signing key.';
    $('#conceptText').textContent = 'The signed claims can be read, but changing them breaks the signature. A bearer token is usable by whoever holds it.';
    $('.concept-illustration').innerHTML = '<div class="concept-box"><span>Browser storage</span><b>signed claims</b></div><span class="concept-arrow">⟷</span><div class="concept-box"><span>Server key</span><b>verify + expiry</b></div>';
    $('#flow').innerHTML = '<div class="flow-node" data-step="0"><span class="node-icon person">♙</span><span class="node-title">You</span><small>credentials</small></div><div class="flow-line"><span></span></div><div class="flow-node" data-step="1"><span class="node-icon browser">▱</span><span class="node-title">Browser</span><small>sends request</small></div><div class="flow-line"><span></span></div><div class="flow-node" data-step="2"><span class="node-icon server">▣</span><span class="node-title">Server</span><small>checks password</small></div><div class="flow-line"><span></span></div><div class="flow-node" data-step="3"><span class="node-icon database">⌁</span><span class="node-title">Token</span><small>signed claims</small></div><div class="flow-line"><span></span></div><div class="flow-node" data-step="4"><span class="node-icon check">✓</span><span class="node-title">Signed in</span><small>request approved</small></div>';
  }
  $('#flowCaption').textContent = flowCaptions[mode][0];
  updateActions(); refreshInspector();
}
function animateFlow() {
  const nodes = $$('.flow-node'), lines = $$('.flow-line span');
  nodes.forEach(n => n.classList.remove('active', 'done'));
  lines.forEach(l => l.style.width = '0');
  nodes.forEach((node, index) => setTimeout(() => {
    nodes.forEach((n, i) => { n.classList.toggle('done', i < index); n.classList.toggle('active', i === index); });
    if (index > 0 && lines[index - 1]) lines[index - 1].style.width = '100%';
    $('#flowCaption').textContent = flowCaptions[mode][index];
  }, index * 480));
}
function showEvents(events) {
  $('#timeline').innerHTML = events.map((event, index) => `<div class="event"><span class="event-dot">${index + 1}</span><div><time>${new Date().toLocaleTimeString([], {hour:'2-digit', minute:'2-digit', second:'2-digit'})}</time><strong>${escapeHtml(event)}</strong><p>${eventDescription(event)}</p></div></div>`).join('');
}
function eventDescription(event) {
  if (event.includes('Received')) return 'A request begins. In production this must travel over HTTPS.';
  if (event.includes('salt')) return 'The salt is unique per account; the password itself is never stored.';
  if (event.includes('Compared')) return 'A constant-time comparison helps avoid leaking hash-match timing.';
  if (event.includes('Generated')) return 'A cryptographically secure random value becomes the browser credential.';
  if (event.includes('Stored')) return 'The raw session ID is kept by the browser; the database stores its digest.';
  if (event.includes('Set-Cookie')) return 'HttpOnly blocks JavaScript from reading the cookie; SameSite limits cross-site sending.';
  if (event.includes('Signed token')) return 'The HMAC key stays on the server. This teaching token is not a standard JWT.';
  if (event.includes('Returned bearer')) return 'This demo keeps the token in sessionStorage, which scripts can read.';
  return 'The server decides whether the credential proves a valid identity.';
}
function escapeHtml(value) { return String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
async function refreshInspector() {
  if (mode === 'token') {
    const now = Math.floor(Date.now()/1000);
    $('#inspectorContent').innerHTML = token && tokenExpires > now
      ? `<div class="session-record"><div class="record-title">✓ TOKEN PRESENT IN BROWSER SESSION</div><div class="record-grid"><div><small>FORMAT</small><strong>Base64url claims + HMAC</strong></div><div><small>EXPIRES IN</small><strong>${Math.max(0, tokenExpires-now)} seconds</strong></div><div><small>STORAGE</small><strong>sessionStorage</strong></div><div><small>REVOCATION</small><strong>Wait for expiry</strong></div></div></div>`
      : '<div class="inspector-empty">No live bearer token in this browser. Sign in to issue one.</div>';
    updateActions(); return;
  }
  try {
    const data = await api('/api/inspect');
    const mine = data.sessions.find(s => s.mine);
    if (!mine) { $('#inspectorContent').innerHTML = '<div class="inspector-empty">No live server session for this browser. Sign in to create one.</div>'; updateActions(); return; }
    const seconds = Math.max(0, mine.expires_at - Math.floor(Date.now()/1000));
    $('#inspectorContent').innerHTML = `<div class="session-record"><div class="record-title">✓ LIVE SERVER SESSION · ${escapeHtml(mine.username)}</div><div class="record-grid"><div><small>STORED ID</small><strong><code>${escapeHtml(mine.id_hash.slice(0, 24))}…</code> (SHA-256)</strong></div><div><small>EXPIRES IN</small><strong>${seconds} seconds</strong></div><div><small>CREATED</small><strong>${new Date(mine.created_at*1000).toLocaleTimeString()}</strong></div><div><small>SERVER RECORDS</small><strong>${data.sessions.length} active</strong></div></div></div>`;
    updateActions(true);
  } catch (e) { $('#inspectorContent').textContent = e.message; }
}
function updateActions(hasSession = Boolean(currentUser)) {
  const live = mode === 'token' ? Boolean(token && tokenExpires > Date.now()/1000) : hasSession;
  $('#expireBtn').disabled = !live || mode === 'token';
  $('#logoutBtn').disabled = !live;
}
function updateState() {
  if (mode === 'token') {
    if (token && tokenExpires <= Date.now()/1000) { token = ''; sessionStorage.removeItem('authlab_token'); sessionStorage.removeItem('authlab_token_expires'); }
    currentUser = token ? currentUser : null;
    updateActions();
    api('/api/state').then(s => { currentUser = s.user; updateActions(); }).catch(() => {});
  } else api('/api/state').then(s => { currentUser = s.user; updateActions(s.check.state === 'valid'); }).catch(() => {});
}
$('#nav').addEventListener('click', e => { const btn = e.target.closest('[data-section]'); if (!btn) return; $$('.nav-item').forEach(n => n.classList.toggle('active', n === btn)); document.getElementById(btn.dataset.section)?.scrollIntoView({behavior:'smooth', block:'start'}); });
$$('.mechanism-card').forEach(card => card.addEventListener('click', () => setMode(card.dataset.mode)));
$$('.auth-tab').forEach(tab => tab.addEventListener('click', () => { authTab = tab.dataset.authTab; $$('.auth-tab').forEach(t => t.classList.toggle('active', t === tab)); $('#submitBtn').innerHTML = `${authTab === 'login' ? 'Sign in' : 'Create account'} <span>→</span>`; $('#password').autocomplete = authTab === 'login' ? 'current-password' : 'new-password'; $('#authResult').textContent = ''; }));
$('#togglePassword').addEventListener('click', () => { const input = $('#password'); input.type = input.type === 'password' ? 'text' : 'password'; $('#togglePassword').textContent = input.type === 'password' ? 'SHOW' : 'HIDE'; });
$('#authForm').addEventListener('submit', async e => {
  e.preventDefault(); const result = $('#authResult'); result.className = 'auth-result'; result.textContent = '';
  const username = $('#username').value.trim(), password = $('#password').value;
  $('#submitBtn').disabled = true;
  try {
    if (authTab === 'signup') { const r = await api('/api/signup', {method:'POST', body:JSON.stringify({username,password})}); result.textContent = r.message; toast('Account created. Sign in to continue.'); $$('.auth-tab')[0].click(); }
    else {
      const r = await api('/api/login', {method:'POST', body:JSON.stringify({username,password,mode})}); currentUser = r.user;
      if (mode === 'token') { token = r.token; tokenExpires = r.expires_at; sessionStorage.setItem('authlab_token',token); sessionStorage.setItem('authlab_token_expires',String(tokenExpires)); }
      showEvents(r.events); animateFlow(); result.textContent = `Welcome, ${r.user.username}. Follow the request timeline →`; updateActions(true); await refreshInspector(); toast('Signed in. Follow the steps below.');
    }
  } catch (err) { result.classList.add('error'); result.textContent = err.message; }
  finally { $('#submitBtn').disabled = false; }
});
$('#refreshInspector').addEventListener('click', refreshInspector);
$('#expireBtn').addEventListener('click', async () => { try { await api('/api/expire',{method:'POST',body:'{}'}); currentUser=null; await updateState(); await refreshInspector(); toast('Session marked expired.'); } catch(e) { toast(e.message); } });
$('#logoutBtn').addEventListener('click', async () => { try { if (mode === 'token') { token=''; tokenExpires=0; sessionStorage.removeItem('authlab_token'); sessionStorage.removeItem('authlab_token_expires'); await api('/api/logout',{method:'POST',body:JSON.stringify({mode})}); } else await api('/api/logout',{method:'POST',body:JSON.stringify({mode})}); currentUser=null; updateActions(false); await refreshInspector(); toast('Signed out.'); } catch(e) { toast(e.message); } });
$('#resetBtn').addEventListener('click', async () => { try { await fetch('/api/logout',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mode:'session'})}); } catch {} token=''; currentUser=null; tokenExpires=0; sessionStorage.removeItem('authlab_token'); sessionStorage.removeItem('authlab_token_expires'); $('#timeline').innerHTML='<div class="empty-log"><span>⌁</span><strong>Your story starts here</strong><small>Sign in to reveal each step.</small></div>'; $('#authForm').reset(); $('#authResult').textContent=''; setMode('session'); updateActions(false); refreshInspector(); toast('Browser lab state cleared.'); });
setMode('session'); updateState();

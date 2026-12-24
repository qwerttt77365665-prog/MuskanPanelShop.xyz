'use strict';
// Muskan Panel Shop - single-file application (Node 18+, no npm packages). Run: node app.js

/* ===== module loader ===== */
const __mods = {}, __cache = {};
function __load(name) {
  if (!__cache[name]) { const m = __cache[name] = { exports: {} }; __mods[name](m, m.exports, (id) => id.startsWith('./') ? __load(id.slice(2)) : require(id)); }
  return __cache[name].exports;
}

/* ===================== lib/netguard.js ===================== */
__mods['netguard'] = function (module, exports, require) {
// Safe outbound HTTPS client (SSRF protection).
//  - https only, no credentials in URL, port 443 only
//  - hostname must be in the caller-supplied allow-list
//  - DNS result is checked at connect time (blocks private / loopback / link-local, defeats DNS rebinding)
//  - redirects are never followed, response size + time are capped
const https = require('https');
const dns = require('dns');
const net = require('net');

const TEST_MODE = process.env.NODE_ENV !== 'production' && process.env.GW_ALLOW_PRIVATE === '1';

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) || a >= 224;
  }
  if (net.isIPv6(ip)) {
    const l = ip.toLowerCase();
    if (l === '::1' || l === '::' || l.startsWith('fe8') || l.startsWith('fe9') || l.startsWith('fea') || l.startsWith('feb') || l.startsWith('fc') || l.startsWith('fd')) return true;
    const m = l.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (m) return isPrivateIp(m[1]);
    return false;
  }
  return true;
}

function safeLookup(hostname, options, cb) {
  if (typeof options === 'function') { cb = options; options = {}; }
  dns.lookup(hostname, { all: true, family: options && options.family }, (err, addrs) => {
    if (err) return cb(err);
    const ok = (addrs || []).filter(a => TEST_MODE || !isPrivateIp(a.address));
    if (!ok.length) { const e = new Error('Blocked: host resolves to a private/internal address'); e.code = 'EGWBLOCKED'; return cb(e); }
    if (options && options.all) return cb(null, ok);
    cb(null, ok[0].address, ok[0].family);
  });
}

function validateGatewayUrl(raw, allowedHosts) {
  let u;
  try { u = new URL(String(raw)); } catch (e) { throw blocked('Invalid URL'); }
  if (u.protocol !== 'https:') throw blocked('Only HTTPS URLs are allowed');
  if (u.username || u.password) throw blocked('Credentials in URL are not allowed');
  if (!TEST_MODE && u.port && u.port !== '443') throw blocked('Only port 443 is allowed');
  const host = u.hostname.toLowerCase();
  if (net.isIP(host) && !TEST_MODE) throw blocked('IP address hosts are not allowed');
  if (host === 'localhost' && !TEST_MODE) throw blocked('localhost is not allowed');
  if (allowedHosts && !allowedHosts.has(host)) throw blocked('Host not allowed: ' + host);
  return u;
}
function blocked(msg) { const e = new Error(msg); e.code = 'EGWBLOCKED'; return e; }

function safeRequest({ url, method = 'GET', headers = {}, body, timeoutMs = 15000, maxBytes = 1024 * 1024, allowedHosts }) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = validateGatewayUrl(url, allowedHosts); } catch (e) { return reject(e); }
    const t0 = Date.now();
    const opts = { method, hostname: u.hostname, port: u.port || 443, path: u.pathname + u.search, headers: { ...headers }, lookup: safeLookup, timeout: timeoutMs, servername: u.hostname };
    if (body != null) opts.headers['Content-Length'] = Buffer.byteLength(body);
    const req = https.request(opts, (res) => {
      const chunks = []; let size = 0;
      res.on('data', (c) => { size += c.length; if (size > maxBytes) { req.destroy(Object.assign(new Error('Response too large'), { code: 'ETOOBIG' })); return; } chunks.push(c); });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8'), ms: Date.now() - t0 }));
      res.on('error', reject);
    });
    const hard = setTimeout(() => req.destroy(Object.assign(new Error('Gateway timeout'), { code: 'ETIMEOUT' })), timeoutMs + 1000);
    req.on('timeout', () => req.destroy(Object.assign(new Error('Gateway timeout'), { code: 'ETIMEOUT' })));
    req.on('error', (e) => { clearTimeout(hard); reject(e); });
    req.on('close', () => clearTimeout(hard));
    if (body != null) req.write(body);
    req.end();
  });
}

module.exports = { safeRequest, validateGatewayUrl, isPrivateIp, TEST_MODE };
};

/* ===================== lib/firebase.js ===================== */
__mods['firebase'] = function (module, exports, require) {
// Zero-dependency Firebase Realtime Database client for the server (REST + service-account OAuth).
// Atomic updates use RTDB ETag conditional writes (same concurrency control the browser SDK's runTransaction uses).
const crypto = require('crypto');

const DEFAULT_DB = 'https://project-otp-b33ec-default-rtdb.europe-west1.firebasedatabase.app';
const DEFAULT_WEB_KEY = 'AIzaSyCCiwJemUXx2TJ26xNqQ_eAeFNg0CyIlHI'; // public web key (same as in index.html)
const b64u = (b) => Buffer.from(b).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');

function parseServiceAccount(raw) {
  if (!raw) return null;
  let s = String(raw).trim();
  try { if (!s.startsWith('{')) s = Buffer.from(s, 'base64').toString('utf8'); const j = JSON.parse(s); if (j.client_email && j.private_key) return j; } catch (e) {}
  return null;
}

class FirebaseDB {
  constructor(env = process.env) {
    this.url = String(env.FIREBASE_DB_URL || DEFAULT_DB).replace(/\/$/, '');
    this.sa = parseServiceAccount(env.FIREBASE_SERVICE_ACCOUNT);
    this.secret = env.FIREBASE_DB_SECRET || '';
    this.webKey = env.FIREBASE_WEB_API_KEY || DEFAULT_WEB_KEY;
    this.tokenUrl = env.GOOGLE_TOKEN_URL || 'https://oauth2.googleapis.com/token';
    this.identityUrl = env.IDENTITY_LOOKUP_URL || 'https://identitytoolkit.googleapis.com/v1/accounts:lookup';
    this.noAuth = env.NODE_ENV !== 'production' && env.FIREBASE_TEST_NO_AUTH === '1'; // tests against a local mock only
    this._tok = null; this._tokExp = 0; this._idCache = new Map();
  }
  configured() { return !!(this.sa || this.secret || this.noAuth); }

  async accessToken() {
    if (this._tok && Date.now() < this._tokExp - 60000) return this._tok;
    const now = Math.floor(Date.now() / 1000);
    const head = b64u(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
    const claim = b64u(JSON.stringify({ iss: this.sa.client_email, scope: 'https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/identitytoolkit', aud: this.tokenUrl, iat: now, exp: now + 3600 }));
    const sig = crypto.createSign('RSA-SHA256').update(head + '.' + claim).sign(this.sa.private_key);
    const r = await fetch(this.tokenUrl, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: head + '.' + claim + '.' + b64u(sig) }), signal: AbortSignal.timeout(10000) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.access_token) throw dbErr('Firebase service-account login failed: ' + (j.error_description || j.error || r.status), 'EFBAUTH');
    this._tok = j.access_token; this._tokExp = Date.now() + (Number(j.expires_in) || 3600) * 1000;
    return this._tok;
  }
  async _url(path, query = {}) {
    const q = new URLSearchParams(query);
    if (this.sa) q.set('access_token', await this.accessToken()); else if (this.secret) q.set('auth', this.secret);
    const clean = String(path || '').split('/').filter(Boolean).map(encodeURIComponent).join('/');
    return `${this.url}/${clean}.json${q.toString() ? '?' + q : ''}`;
  }
  async _req(method, path, { body, headers = {}, query } = {}) {
    if (!this.configured()) throw dbErr('Server Firebase credentials not configured (set FIREBASE_SERVICE_ACCOUNT)', 'ENOFB');
    const r = await fetch(await this._url(path, query), { method, headers: { 'Content-Type': 'application/json', ...headers }, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(15000) });
    const text = await r.text(); let json = null; try { json = text ? JSON.parse(text) : null; } catch (e) {}
    return { status: r.status, ok: r.ok, json, etag: r.headers.get('etag'), text };
  }
  _fail(r, what) { return dbErr(`Firebase ${what} failed (HTTP ${r.status})${r.json && r.json.error ? ': ' + r.json.error : ''}`, 'EFB' + r.status); }

  /** REST query. Only $key ordering is used by the server (always indexed): query('orders', { orderBy: '$key', limitToLast: 30 }) */
  async query(path, q = {}) {
    const query = {}; for (const [k, v] of Object.entries(q)) query[k] = typeof v === 'number' ? String(v) : JSON.stringify(v);
    const r = await this._req('GET', path, { query }); if (!r.ok) throw this._fail(r, 'query ' + path); return r.json;
  }
  async get(path) { const r = await this._req('GET', path); if (!r.ok) throw this._fail(r, 'read ' + path); return r.json; }
  async set(path, value) { const r = await this._req('PUT', path, { body: value }); if (!r.ok) throw this._fail(r, 'write ' + path); return value; }
  async update(path, obj) { const r = await this._req('PATCH', path, { body: obj }); if (!r.ok) throw this._fail(r, 'update ' + path); return obj; }
  async remove(path) { const r = await this._req('DELETE', path); if (!r.ok) throw this._fail(r, 'delete ' + path); }
  async push(path, value) { const r = await this._req('POST', path, { body: value }); if (!r.ok) throw this._fail(r, 'push ' + path); return r.json && r.json.name; }

  /** create only if nothing exists at path. returns true if created. */
  async createIfAbsent(path, value) {
    const r = await this._req('PUT', path, { body: value, headers: { 'if-match': 'null_etag' } });
    if (r.status === 412) return false;
    if (!r.ok) throw this._fail(r, 'create ' + path);
    return true;
  }

  /** Atomic read-modify-write. fn(current) -> new value, or undefined to abort. */
  async transaction(path, fn, tries = 12) {
    for (let i = 0; i < tries; i++) {
      const g = await this._req('GET', path, { headers: { 'X-Firebase-ETag': 'true' } });
      if (!g.ok) throw this._fail(g, 'read ' + path);
      const cur = g.json === undefined ? null : g.json;
      const next = fn(cur);
      if (next === undefined) return { committed: false, value: cur };
      const w = next === null
        ? await this._req('DELETE', path, { headers: { 'if-match': g.etag || 'null_etag' } })
        : await this._req('PUT', path, { body: next, headers: { 'if-match': g.etag || 'null_etag' } });
      if (w.status === 412) { await new Promise(r => setTimeout(r, 15 + Math.random() * 40)); continue; }
      if (!w.ok) throw this._fail(w, 'transaction ' + path);
      return { committed: true, value: next };
    }
    throw dbErr('Firebase transaction contention, try again', 'ETXN');
  }

  /** Disable a Firebase Auth account (best effort; needs the service account to have Firebase Auth admin rights) */
  async disableAuthUser(localId) {
    if (!this.sa || !localId) return false;
    const r = await fetch(`https://identitytoolkit.googleapis.com/v1/projects/${encodeURIComponent(this.sa.project_id)}/accounts:update`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + await this.accessToken() }, body: JSON.stringify({ localId, disableUser: true }) });
    return r.ok;
  }

  /** Verify a Firebase Auth ID token (admin panel login) -> { uid, email } */
  async verifyIdToken(idToken) {
    if (!idToken || idToken.length > 4096) throw dbErr('Missing token', 'EAUTH');
    const k = crypto.createHash('sha256').update(idToken).digest('hex');
    const hit = this._idCache.get(k); if (hit && hit.exp > Date.now()) return hit.user;
    const r = await fetch(`${this.identityUrl}?key=${encodeURIComponent(this.webKey)}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ idToken }), signal: AbortSignal.timeout(10000) });
    const j = await r.json().catch(() => ({}));
    const u = j && j.users && j.users[0];
    if (!r.ok || !u || !u.email) throw dbErr('Invalid or expired admin login', 'EAUTH');
    const user = { uid: u.localId, email: String(u.email).toLowerCase(), emailVerified: !!u.emailVerified };
    this._idCache.set(k, { user, exp: Date.now() + 5 * 60000 });
    if (this._idCache.size > 200) this._idCache.clear();
    return user;
  }
}
function dbErr(m, code) { const e = new Error(m); e.code = code; return e; }

module.exports = { FirebaseDB, parseServiceAccount };
};

/* ===================== lib/gateways.js ===================== */
__mods['gateways'] = function (module, exports, require) {
// Payment gateway adapters. Each gateway has its OWN request format - they are NOT assumed to be identical.
//   fam    : FamGateway   - GET  <base>/api/qr.php , GET <base>/api/verify-order.php       (copied from the working integration)
//   zapupi : ZapUPI       - POST <base>/api/create-order , POST <base>/api/order-status    (copied from the bot's working code)
//   custom : anything else (e.g. Mivopay) - driven by an admin-supplied JSON mapping. Without a mapping it refuses to
//            run and says "API documentation needed" instead of guessing.
const { safeRequest, validateGatewayUrl } = require('./netguard');

const lc = (x) => String(x == null ? '' : x).trim().toLowerCase();
const round2 = (n) => Math.round((Number(n) + Number.EPSILON) * 100) / 100;
const PAID = ['success', 'paid', 'completed', 'confirmed', 'successful', 'captured', 'credited'];
const FAILED = ['failed', 'failure', 'cancelled', 'canceled', 'rejected', 'declined'];
const EXPIRED = ['expired', 'timeout', 'timed_out', 'timedout'];
const AUTHBAD = /unauthori[sz]ed|invalid.{0,12}(api|zap|key|token|credential)|api.?key.{0,20}(invalid|wrong|missing|required)|forbidden|access denied/i;

const getPath = (o, p) => { if (!p) return undefined; return String(p).split('.').reduce((a, k) => (a == null ? undefined : a[k]), o); };
const pick = (o, paths) => { for (const p of paths) { const v = getPath(o, p); if (v !== undefined && v !== null && v !== '') return v; } return undefined; };

class GatewayError extends Error { constructor(message, code, extra) { super(message); this.code = code || 'EGATEWAY'; Object.assign(this, extra || {}); } }

function inferStyle(g) {
  if (g.style && ['fam', 'zapupi', 'custom'].includes(g.style)) return g.style;
  let h = ''; try { h = new URL(g.baseUrl).hostname.toLowerCase(); } catch (e) {}
  if (/famgateway/.test(h)) return 'fam';
  if (/zapupi/.test(h)) return 'zapupi';
  return 'custom';
}
const LEGACY_FAM_PATHS = ['/api/qr.php', '/api/verify-order.php'];
const DEFAULT_PATHS = {
  fam: { create: '/api/qr.php', verify: '/api/verify-order.php' },
  zapupi: { create: '/api/create-order', verify: '/api/order-status' },
  custom: { create: '', verify: '' }
};
function resolvePaths(g, style) {
  let c = g.createPath || '', v = g.verifyPath || '';
  // The admin panel pre-filled ZapUPI with FamGateway's paths (/api/qr.php). Those are wrong for ZapUPI -> use the real ones.
  if (style === 'zapupi') { if (!c || LEGACY_FAM_PATHS.includes(c)) c = DEFAULT_PATHS.zapupi.create; if (!v || LEGACY_FAM_PATHS.includes(v)) v = DEFAULT_PATHS.zapupi.verify; }
  if (style === 'fam') { c = c || DEFAULT_PATHS.fam.create; v = v || DEFAULT_PATHS.fam.verify; }
  return { create: c, verify: v };
}
function endpoint(g, path) {
  if (!path || !String(path).startsWith('/') || /\.\.|\/\/|[#\\@\s]/.test(path)) throw new GatewayError('Gateway path galat hai: ' + path, 'EBADCONFIG');
  const base = new URL(g.baseUrl);
  const u = new URL(base.origin + path);
  if (u.origin !== base.origin) throw new GatewayError('Gateway path base host se bahar ja raha hai', 'EBADCONFIG');
  return u;
}
const hostsOf = (g) => new Set([new URL(g.baseUrl).hostname.toLowerCase()]);

/** one HTTP call -> { status, json, text, ms } ; network failures become GatewayError with a real message */
async function call(g, { method, url, headers = {}, body, timeoutMs }) {
  let r;
  try { r = await safeRequest({ url: url.toString(), method, headers: { Accept: 'application/json', ...headers }, body, timeoutMs: timeoutMs || 20000, allowedHosts: hostsOf(g) }); }
  catch (e) {
    const code = e.code === 'ETIMEOUT' ? 'ETIMEOUT' : e.code === 'EGWBLOCKED' ? 'EGWBLOCKED' : 'ENETWORK';
    const msg = e.code === 'ETIMEOUT' ? 'Gateway timeout (20s) - server ne jawab nahi diya'
      : e.code === 'EGWBLOCKED' ? 'Request block hui: ' + e.message
      : e.code === 'ENOTFOUND' ? 'Gateway ka domain nahi mila (DNS): ' + new URL(g.baseUrl).hostname
      : e.code === 'ECONNREFUSED' ? 'Gateway ne connection refuse kiya'
      : /certificate|SSL|TLS/i.test(e.message || '') ? 'Gateway ka HTTPS certificate galat hai: ' + e.message
      : 'Gateway se connect nahi ho paya: ' + (e.code || e.message);
    throw new GatewayError(msg, code);
  }
  let json = null; try { json = JSON.parse(r.text); } catch (e) {}
  return { status: r.status, json, text: r.text, ms: r.ms, contentType: String(r.headers['content-type'] || '') };
}
const snippet = (t, key) => { let s = String(t || '').replace(/\s+/g, ' ').slice(0, 240); if (key) s = s.split(key).join('***'); return s; };

/** Strict reading of a verify response. Inner payment status wins over the outer "request ok" status. */
function interpret(j) {
  if (!j || typeof j !== 'object') return { state: 'unknown' };
  const d = (j.data && typeof j.data === 'object' && !Array.isArray(j.data)) ? j.data : {};
  const inner = lc(pick(d, ['status', 'payment_status', 'txn_status', 'order_status']));
  const outer = lc(j.status);
  const msg = String(j.message || j.error || d.message || '');
  const flagPaid = d.is_paid === true || d.paid === true || j.is_paid === true || j.paid === true;
  const cls = (s) => PAID.includes(s) ? 'paid' : EXPIRED.includes(s) ? 'expired' : FAILED.includes(s) ? 'failed' : 'pending';
  let state;
  if (inner) state = cls(inner);
  else if (flagPaid) state = 'paid';
  else if (AUTHBAD.test(outer) || AUTHBAD.test(msg)) state = 'unauthorized';
  else if (outer) state = outer === 'error' || outer === 'fail' ? (/not.?found|no.?order|invalid.?order/i.test(msg) ? 'notfound' : 'error') : cls(outer);
  else state = 'unknown';
  const amt = pick(d, ['amount', 'paid_amount', 'payable_amount']) ?? pick(j, ['amount']);
  return {
    state, message: msg,
    orderId: pick(d, ['order_id', 'orderId', 'client_order_id']) ?? pick(j, ['order_id']),
    amount: amt == null || isNaN(Number(amt)) ? null : round2(amt),
    reference: String(pick(d, ['utr', 'reference', 'txn_id', 'rrn', 'transaction_id']) ?? '')
  };
}

/* ------------------------------------------------------------------ FAM */
const fam = {
  async create(g, { amount, name, phone, redirectUrl }) {
    const p = resolvePaths(g, 'fam'); const q = new URLSearchParams({ api_key: g.apiKey, amount: amount.toFixed(2), customer_name: name || 'user' });
    if (phone) q.set('customer_phone', phone); if (redirectUrl) q.set('redirect_url', redirectUrl);
    const u = endpoint(g, p.create); u.search = q.toString();
    const r = await call(g, { method: 'GET', url: u, headers: { 'X-Api-Key': g.apiKey } });
    if (!r.json) throw new GatewayError(`Gateway ne JSON nahi diya (HTTP ${r.status}): ${snippet(r.text, g.apiKey)}`, 'EBADRESPONSE', { http: r.status });
    if (lc(r.json.status) !== 'success' || !r.json.data) throw new GatewayError(r.json.message || `Order create nahi hua (HTTP ${r.status})`, AUTHBAD.test(JSON.stringify(r.json)) ? 'EAUTH' : 'EREJECTED', { http: r.status });
    const d = r.json.data;
    const orderId = d.order_id; const url = d.checkout_url || d.payment_url || d.qr_url; const qr = d.qr_url || d.qr || '';
    if (!orderId) throw new GatewayError('Gateway ne order ID return nahi kiya', 'EBADRESPONSE');
    if (!url) throw new GatewayError('Gateway ne checkout/QR URL return nahi kiya', 'EBADRESPONSE');
    return { gatewayOrderId: String(orderId), checkoutUrl: String(url), qr: String(qr || ''), amount: round2(d.amount ?? amount), payAmount: round2(d.payable_amount ?? d.amount ?? amount), expiresIn: Number(d.expires_in) || 0 };
  },
  async verify(g, orderId) {
    const p = resolvePaths(g, 'fam'); let sawJson = false, last = null, unauthorized = false, expired = false, mismatch = false;
    const attempts = [
      () => { const u = endpoint(g, p.verify); u.search = new URLSearchParams({ order_id: orderId }).toString(); return call(g, { method: 'GET', url: u, headers: { 'X-Api-Key': g.apiKey } }); },
      () => { const u = endpoint(g, p.verify); u.search = new URLSearchParams({ api_key: g.apiKey, order_id: orderId }).toString(); return call(g, { method: 'GET', url: u }); },
      () => { const u = endpoint(g, '/api/checkout-status.php'); u.search = new URLSearchParams({ order_id: orderId }).toString(); return call(g, { method: 'GET', url: u }); }
    ];
    let netErr = null;
    for (const a of attempts) {
      let r; try { r = await a(); } catch (e) { netErr = e; continue; }
      if (!r.json) continue; sawJson = true; last = r;
      const it = interpret(r.json);
      if (it.state === 'unauthorized' || r.status === 401 || r.status === 403) { unauthorized = true; continue; }
      if (it.orderId && String(it.orderId) !== String(orderId)) { mismatch = true; continue; }
      if (it.state === 'paid' && r.status === 200) return { ...it, raw: r.json };
      if (it.state === 'expired') expired = true;
      if (it.state === 'failed') return { ...it, raw: r.json };
    }
    if (mismatch) return { state: 'error', message: 'Gateway ne alag order ID return kiya (mismatch)' };
    if (expired) return { state: 'expired' };
    if (!sawJson) throw netErr || new GatewayError('Gateway ne JSON nahi diya', 'EBADRESPONSE');
    if (unauthorized) return { state: 'unauthorized', message: 'API key galat hai ya gateway ne reject ki' };
    return { state: 'pending', message: last && last.json && last.json.message || '' };
  },
  probeVerify(g, orderId) {
    const p = resolvePaths(g, 'fam'); const u = endpoint(g, p.verify); u.search = new URLSearchParams({ order_id: orderId }).toString();
    return call(g, { method: 'GET', url: u, headers: { 'X-Api-Key': g.apiKey }, timeoutMs: 12000 });
  },
  needsMapping: false
};

/* --------------------------------------------------------------- ZAPUPI */
const zapupi = {
  async create(g, { amount, name, redirectUrl, webhookUrl, orderRef }) {
    const p = resolvePaths(g, 'zapupi'); const payload = { zap_key: g.apiKey, amount: String(round2(amount)), order_id: orderRef, remark: `Wallet Deposit | ${name || 'user'}` };
    if (redirectUrl) Object.assign(payload, { success_url: redirectUrl, failed_url: redirectUrl, timeout_url: redirectUrl });
    if (webhookUrl) payload.webhook_url = webhookUrl;
    const r = await call(g, { method: 'POST', url: endpoint(g, p.create), headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    if (!r.json) throw new GatewayError(`ZapUPI ne JSON nahi diya (HTTP ${r.status}): ${snippet(r.text, g.apiKey)}`, 'EBADRESPONSE', { http: r.status });
    const url = r.json.payment_url || (r.json.data && (r.json.data.payment_url || r.json.data.checkout_url));
    if (lc(r.json.status) !== 'success' || !url) throw new GatewayError(r.json.message || 'ZapUPI ne valid payment link return nahi kiya', AUTHBAD.test(JSON.stringify(r.json)) ? 'EAUTH' : 'EREJECTED', { http: r.status });
    const d = r.json.data || {};
    return { gatewayOrderId: orderRef, checkoutUrl: String(url), qr: String(d.qr_url || d.qr || ''), amount: round2(amount), payAmount: round2(d.payable_amount ?? amount), expiresIn: 0 };
  },
  async verify(g, orderId) {
    const p = resolvePaths(g, 'zapupi');
    const r = await call(g, { method: 'POST', url: endpoint(g, p.verify), headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ zap_key: g.apiKey, order_id: orderId }) });
    if (!r.json) throw new GatewayError(`ZapUPI ne JSON nahi diya (HTTP ${r.status}): ${snippet(r.text, g.apiKey)}`, 'EBADRESPONSE', { http: r.status });
    if (r.status === 401 || r.status === 403 || AUTHBAD.test(JSON.stringify(r.json))) return { state: 'unauthorized', message: r.json.message || 'Zap key galat hai' };
    if (lc(r.json.status) !== 'success') { const it = interpret(r.json); return { ...it, state: it.state === 'paid' ? 'pending' : it.state }; } // outer must be success for ZapUPI
    const it = interpret(r.json);
    if (it.orderId && String(it.orderId) !== String(orderId)) return { state: 'error', message: 'Gateway ne alag order ID return kiya (mismatch)' };
    return { ...it, raw: r.json };
  },
  probeVerify(g, orderId) {
    const p = resolvePaths(g, 'zapupi');
    return call(g, { method: 'POST', url: endpoint(g, p.verify), headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ zap_key: g.apiKey, order_id: orderId }), timeoutMs: 12000 });
  },
  needsMapping: false
};

/* --------------------------------------------------------------- CUSTOM */
function parseMapping(g) {
  let m = g.mapping; if (typeof m === 'string') { try { m = JSON.parse(m); } catch (e) { m = null; } }
  if (!m || typeof m !== 'object' || !m.create || !m.verify || !m.create.orderIdPath && !m.create.clientOrderId || !(m.create.urlPath || m.create.qrPath) || !m.verify.statusPath || !(m.verify.paidValues || []).length) return null;
  return m;
}
function buildReq(g, spec, values) {
  const method = String(spec.method || 'POST').toUpperCase() === 'GET' ? 'GET' : 'POST';
  const f = spec.fields || {}; const data = {};
  for (const k of Object.keys(f)) if (values[k] !== undefined && values[k] !== '') data[f[k]] = values[k];
  Object.assign(data, spec.extra || {});
  const headers = {}; const authName = spec.authName || 'api_key'; const authVal = (spec.authPrefix || '') + g.apiKey;
  if (spec.authIn === 'header') headers[authName] = authVal; else data[authName] = g.apiKey;
  const bodyType = spec.body || (method === 'GET' ? 'query' : 'json');
  const u = endpoint(g, spec.path); let body;
  if (method === 'GET' || bodyType === 'query') u.search = new URLSearchParams(data).toString();
  else if (bodyType === 'form') { body = new URLSearchParams(data).toString(); headers['Content-Type'] = 'application/x-www-form-urlencoded'; }
  else { body = JSON.stringify(data); headers['Content-Type'] = 'application/json'; }
  return { method, url: u, headers, body };
}
const custom = {
  needsMapping: true,
  async create(g, { amount, name, phone, redirectUrl, webhookUrl, orderRef }) {
    const m = parseMapping(g); if (!m) throw new GatewayError('Is gateway ka API format configure nahi hai - gateway ki API documentation chahiye (Admin > Edit gateway > API format).', 'ENEEDSDOCS');
    const c = m.create; const spec = { ...c, path: resolvePaths(g, 'custom').create };
    const r = await call(g, buildReq(g, spec, { amount: amount.toFixed(2), orderId: orderRef, name, phone, redirect: redirectUrl, webhook: webhookUrl, remark: 'Wallet Deposit' }));
    if (!r.json) throw new GatewayError(`Gateway ne JSON nahi diya (HTTP ${r.status}): ${snippet(r.text, g.apiKey)}`, 'EBADRESPONSE', { http: r.status });
    const okv = (c.okValues || ['success']).map(lc);
    if (c.okPath && !okv.includes(lc(getPath(r.json, c.okPath)))) throw new GatewayError(String(getPath(r.json, c.messagePath || 'message') || 'Order create nahi hua'), AUTHBAD.test(JSON.stringify(r.json)) ? 'EAUTH' : 'EREJECTED', { http: r.status });
    const oid = c.clientOrderId ? orderRef : getPath(r.json, c.orderIdPath);
    const url = getPath(r.json, c.urlPath) || getPath(r.json, c.qrPath);
    if (!oid || !url) throw new GatewayError('Gateway response me order ID / payment URL nahi mila (mapping check karo)', 'EBADRESPONSE');
    const amt = c.amountPath ? getPath(r.json, c.amountPath) : null;
    return { gatewayOrderId: String(oid), checkoutUrl: String(url), qr: String(getPath(r.json, c.qrPath) || ''), amount: round2(amt ?? amount), payAmount: round2(amt ?? amount), expiresIn: 0 };
  },
  async verify(g, orderId) {
    const m = parseMapping(g); if (!m) throw new GatewayError('Is gateway ka API format configure nahi hai - gateway ki API documentation chahiye.', 'ENEEDSDOCS');
    const v = m.verify; const spec = { ...v, path: resolvePaths(g, 'custom').verify };
    const r = await call(g, buildReq(g, spec, { orderId }));
    if (!r.json) throw new GatewayError(`Gateway ne JSON nahi diya (HTTP ${r.status})`, 'EBADRESPONSE', { http: r.status });
    if (r.status === 401 || r.status === 403 || AUTHBAD.test(JSON.stringify(r.json))) return { state: 'unauthorized', message: String(r.json.message || 'API key galat hai') };
    if (v.okPath && !(v.okValues || ['success']).map(lc).includes(lc(getPath(r.json, v.okPath)))) return { state: 'error', message: String(getPath(r.json, v.messagePath || 'message') || 'Gateway error') };
    const st = lc(getPath(r.json, v.statusPath));
    const state = (v.paidValues || []).map(lc).includes(st) ? 'paid' : (v.expiredValues || EXPIRED).map(lc).includes(st) ? 'expired' : (v.failedValues || FAILED).map(lc).includes(st) ? 'failed' : 'pending';
    const ret = v.orderIdPath ? getPath(r.json, v.orderIdPath) : undefined;
    if (ret != null && String(ret) !== String(orderId)) return { state: 'error', message: 'Gateway ne alag order ID return kiya (mismatch)' };
    const a = v.amountPath ? getPath(r.json, v.amountPath) : null;
    return { state, amount: a == null || isNaN(Number(a)) ? null : round2(a), reference: String(v.refPath ? (getPath(r.json, v.refPath) || '') : ''), raw: r.json };
  },
  probeVerify(g, orderId) {
    const m = parseMapping(g); if (!m) throw new GatewayError('API format (documentation) configure nahi hai', 'ENEEDSDOCS');
    return call(g, { ...buildReq(g, { ...m.verify, path: resolvePaths(g, 'custom').verify }, { orderId }), timeoutMs: 12000 });
  }
};
const ADAPTERS = { fam, zapupi, custom };
const adapterFor = (g) => ADAPTERS[inferStyle(g)];

/* --------------------------------------------------------- validation */
function validateGatewayConfig(rec) {
  const errs = [];
  if (!rec.name || String(rec.name).length > 60) errs.push('Gateway name zaroori hai (max 60 chars)');
  try { validateGatewayUrl(rec.baseUrl, null); const u = new URL(rec.baseUrl); if (u.pathname !== '/' && u.pathname !== '') errs.push('API URL sirf base host hona chahiye (path alag field me)'); } catch (e) { errs.push('API URL valid https:// URL hona chahiye (' + e.message + ')'); }
  for (const k of ['createPath', 'verifyPath']) if (rec[k] && (!String(rec[k]).startsWith('/') || /\.\.|\/\/|[#\\@\s]/.test(rec[k]))) errs.push(k + ' "/" se shuru hona chahiye (jaise /api/qr.php)');
  if (!(rec.minAmount > 0)) errs.push('Min amount > 0 hona chahiye');
  if (!(rec.maxAmount >= rec.minAmount)) errs.push('Max amount, min se kam nahi ho sakta');
  if (!['fam', 'zapupi', 'custom'].includes(rec.style)) errs.push('API style galat hai');
  if (rec.style === 'custom' && rec.mapping) { try { const m = typeof rec.mapping === 'string' ? JSON.parse(rec.mapping) : rec.mapping; if (typeof m !== 'object') throw 0; } catch (e) { errs.push('API format JSON valid nahi hai'); } }
  return errs;
}

/* --------------------------------------------------------------- TEST */
/** Safe connection test. NEVER reports "connected" just because a dummy order returned an error.
 *  levels: unreachable | bad_endpoint | auth_failed | needs_docs | reachable | verified
 *  `deep` also creates one real UNPAID order at the minimum amount (no money moves unless someone pays it). */
async function testGateway(g, { deep = false, redirectUrl = '' } = {}) {
  const style = inferStyle(g); const ad = ADAPTERS[style]; const out = { style, level: 'unknown', message: '', details: {}, createdOrder: null };
  if (!g.apiKey) { out.level = 'auth_failed'; out.message = 'API key set nahi hai.'; return out; }
  if (ad.needsMapping && !parseMapping(g)) { out.level = 'needs_docs'; out.message = 'Is gateway ka request/response format (API documentation) abhi configure nahi hai - bina docs ke connect hone ka dawa nahi kiya ja sakta.'; return out; }
  let r;
  try { r = await ad.probeVerify(g, 'TESTPROBE' + Date.now().toString(36)); }
  catch (e) { out.level = e.code === 'ENEEDSDOCS' ? 'needs_docs' : 'unreachable'; out.message = e.message; return out; }
  out.details = { http: r.status, contentType: r.contentType, ms: r.ms, body: snippet(r.text, g.apiKey) };
  if (r.status === 401 || r.status === 403 || (r.json && AUTHBAD.test(JSON.stringify(r.json)))) { out.level = 'auth_failed'; out.message = 'Gateway ne API key reject ki: ' + out.details.body; return out; }
  if (!r.json) { out.level = 'bad_endpoint'; out.message = `Endpoint JSON nahi de raha (HTTP ${r.status}, ${r.contentType || 'no content-type'}) - base URL / path galat ho sakta hai.`; return out; }
  const orderMissing = /not.?found|no.?(such.?)?order|invalid.?order|order.{0,20}(exist|found)/i.test(JSON.stringify(r.json));
  if ((r.status === 404 && !orderMissing) || r.status >= 500) { out.level = 'bad_endpoint'; out.message = `Endpoint ne HTTP ${r.status} diya - path galat ya gateway down.`; return out; }
  out.level = 'reachable';
  out.message = 'Gateway JSON me jawab de raha hai aur API key reject nahi hui. (Pakka "verified" tabhi hoga jab ek asli order create ho jaye.)';
  if (deep) {
    try {
      const o = await ad.create(g, { amount: Math.max(Number(g.minAmount) || 1, 1), name: 'gateway-test', phone: '', redirectUrl, orderRef: (style === 'zapupi' ? 'ZAPUPITEST' : 'TEST') + Date.now().toString(36).toUpperCase() });
      out.level = 'verified'; out.message = 'Asli test order create ho gaya (unpaid). Gateway sach me connected hai.'; out.createdOrder = { orderId: o.gatewayOrderId, checkoutUrl: o.checkoutUrl, amount: o.amount };
    } catch (e) { out.level = e.code === 'EAUTH' ? 'auth_failed' : e.code === 'ENEEDSDOCS' ? 'needs_docs' : 'reachable'; out.message = 'Deep test fail: ' + e.message; out.details.createError = e.message; }
  }
  return out;
}

module.exports = { inferStyle, adapterFor, resolvePaths, validateGatewayConfig, testGateway, interpret, GatewayError, round2, parseMapping, ADAPTERS };
};

/* ===================== lib/payments.js ===================== */
__mods['payments'] = function (module, exports, require) {
// Payment orders: create -> verify (server side, with gateway API) -> atomic one-time wallet credit.
// The browser can never mark an order paid. Only verifyPayment() does, after the gateway itself confirms.
const crypto = require('crypto');
const { adapterFor, inferStyle, validateGatewayConfig, testGateway, round2 } = require('./gateways');

const ORDER_TTL_MS = 10 * 60 * 1000;          // shown to the user as the payment window
const RECONCILE_WINDOW_MS = 60 * 60 * 1000;   // server keeps checking pending orders for 1 hour (late payments still get credited)
const MAX_AMOUNT_HARD = 1000000;
const safeKey = (s) => String(s).replace(/[.#$\[\]\/\s]/g, '_').slice(0, 120);
const nowIN = () => new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' });

class PayError extends Error { constructor(message, code, status = 400) { super(message); this.code = code; this.status = status; } }

class Payments {
  constructor(fb, env = process.env, log = console) { this.fb = fb; this.env = env; this.log = log; this.requireGwAmount = env.REQUIRE_GATEWAY_AMOUNT === '1'; this.notify = null; }

  /* ---------------- gateway store (public node + server-only secret node) ---------------- */
  async loadGateways() {
    const [pub, sec] = await Promise.all([this.fb.get('payment_gateways'), this.fb.get('gateway_secrets')]);
    return Object.entries(pub || {}).filter(([, g]) => g && typeof g === 'object').map(([id, g]) => ({
      id, ...g, style: inferStyle(g), apiKey: (sec && sec[id] && sec[id].apiKey) || g.apiKey || '', baseUrl: String(g.baseUrl || '').replace(/\/$/, '')
    }));
  }
  async loadGateway(id) { const l = await this.loadGateways(); return l.find(g => g.id === id) || null; }
  publicView(g) { const { apiKey, mapping, ...rest } = g; return { ...rest, keySet: !!apiKey, keyHint: apiKey ? '••••' + String(apiKey).slice(-3) : '', mapping: typeof mapping === 'string' ? mapping : mapping ? JSON.stringify(mapping) : '' }; }

  /** move any apiKey that is sitting in the browser-readable node into gateway_secrets (nothing is deleted before it is copied) */
  async migrateGateways() {
    const pub = (await this.fb.get('payment_gateways')) || {}; let moved = 0, created = 0;
    for (const [id, g] of Object.entries(pub)) {
      if (!g || typeof g !== 'object' || !g.apiKey) continue;
      await this.fb.set(`gateway_secrets/${id}/apiKey`, String(g.apiKey));
      const back = await this.fb.get(`gateway_secrets/${id}/apiKey`);
      if (back !== String(g.apiKey)) throw new PayError('Secret copy verify nahi hui, migration roki gayi', 'EMIGRATE', 500);
      await this.fb.update(`payment_gateways/${id}`, { apiKey: null, keySet: true, keyHint: '••••' + String(g.apiKey).slice(-3), style: inferStyle(g) });
      moved++;
    }
    const old = await this.fb.get('auto_payment_settings'); // legacy single-gateway settings (old "Auto Payment")
    if (old && old.apiKey && !old.migrated) {
      const exists = (await this.loadGateways()).some(g => g.apiKey === old.apiKey);
      if (!exists) {
        const id = await this.fb.push('payment_gateways', { name: 'FAM Gateway', baseUrl: 'https://famgateway.in', createPath: '/api/qr.php', verifyPath: '/api/verify-order.php', style: 'fam', minAmount: Number(old.minAmount) || 1, maxAmount: Number(old.maxAmount) || 50000, priority: 1, enabled: !!old.enabled, keySet: true, keyHint: '••••' + String(old.apiKey).slice(-3), createdAt: Date.now(), updatedAt: Date.now() });
        await this.fb.set(`gateway_secrets/${id}/apiKey`, String(old.apiKey)); created++;
      }
      await this.fb.update('auto_payment_settings', { migrated: true, enabled: false, apiKey: null });
    }
    return { moved, created };
  }

  async saveGateway(input) {
    const id = input.id ? String(input.id) : '';
    const old = id ? await this.loadGateway(id) : null;
    if (id && !old) throw new PayError('Gateway nahi mila', 'ENOTFOUND', 404);
    const style = ['fam', 'zapupi', 'custom'].includes(input.style) ? input.style : inferStyle(input);
    let base = String(input.baseUrl || '').trim().replace(/^http:\/\//i, 'https://'); let cp = String(input.createPath || '').trim(), vp = String(input.verifyPath || '').trim();
    try { const u = new URL(base); if (u.pathname && u.pathname !== '/') { // admin pasted a full endpoint -> split into base + path
      if (!cp) cp = u.pathname; base = u.origin; } else base = u.origin; } catch (e) {}
    const rec = { name: String(input.name || '').trim(), baseUrl: base, createPath: cp, verifyPath: vp, style, minAmount: Number(input.minAmount) || 1, maxAmount: Number(input.maxAmount) || 50000, priority: parseInt(input.priority, 10) || 100, enabled: input.enabled !== false, updatedAt: Date.now() };
    if (style === 'custom') rec.mapping = typeof input.mapping === 'string' ? input.mapping.trim() : (input.mapping ? JSON.stringify(input.mapping) : '');
    else rec.mapping = null;
    const errs = validateGatewayConfig({ ...rec, mapping: rec.mapping || undefined });
    const newKey = String(input.apiKey || '').trim();
    if (!newKey && !(old && old.apiKey)) errs.push('API key zaroori hai');
    if (errs.length) throw new PayError(errs.join('. '), 'EVALIDATION', 400);
    const key = newKey || old.apiKey;
    let rid = id;
    if (newKey || !old) { // secret first, so a gateway never exists without its key
      if (!rid) rid = await this.fb.push('payment_gateways', { name: rec.name, createdAt: Date.now() });
      await this.fb.set(`gateway_secrets/${rid}/apiKey`, key);
    }
    Object.assign(rec, { keySet: true, keyHint: '••••' + key.slice(-3), apiKey: null });
    if (!old) rec.createdAt = Date.now();
    if (old && (old.baseUrl !== base || newKey)) Object.assign(rec, { status: 'unknown', statusNote: 'Config badla - dobara Test karo', lastCheck: null, lastCreateOkAt: null });
    await this.fb.update(`payment_gateways/${rid}`, rec);
    return rid;
  }
  async deleteGateway(id) { await this.fb.remove(`payment_gateways/${id}`); await this.fb.remove(`gateway_secrets/${id}`); }
  async toggleGateway(id, enabled) { const g = await this.loadGateway(id); if (!g) throw new PayError('Gateway nahi mila', 'ENOTFOUND', 404); await this.fb.update(`payment_gateways/${id}`, { enabled: enabled === undefined ? !g.enabled : !!enabled, updatedAt: Date.now() }); }
  async setPrimary(id) {
    const list = await this.loadGateways(); if (!list.some(g => g.id === id)) throw new PayError('Gateway nahi mila', 'ENOTFOUND', 404);
    const ups = {}; list.forEach(g => { ups[`${g.id}/priority`] = g.id === id ? 1 : Math.max(2, Number(g.priority) === 1 ? 2 : Number(g.priority) || 100); });
    await this.fb.update('payment_gateways', ups);
  }
  async testGatewayById(id, { deep, redirectUrl } = {}) {
    const g = await this.loadGateway(id); if (!g) throw new PayError('Gateway nahi mila', 'ENOTFOUND', 404);
    const res = await testGateway(g, { deep, redirectUrl });
    const ups = { status: res.level, statusNote: res.message.slice(0, 300), lastCheck: Date.now() };
    if (res.level === 'verified') ups.lastCreateOkAt = Date.now();
    await this.fb.update(`payment_gateways/${id}`, ups);
    return res;
  }

  /* ---------------- create order ---------------- */
  async createPayment({ uid, amount, gatewayId, name, phone, returnUrl, publicBase }) {
    uid = String(uid || ''); if (!/^[A-Za-z0-9_\-]{1,100}$/.test(uid)) throw new PayError('User ID galat hai', 'EUSER');
    const user = await this.fb.get(`users/${uid}`);
    if (!user || typeof user !== 'object') throw new PayError('User nahi mila. Dobara login karo.', 'EUSER', 404);
    if (user.status === 'Banned') throw new PayError('Aapka account suspended hai.', 'EBANNED', 403);
    amount = Number(amount); if (!Number.isFinite(amount) || amount <= 0 || amount > MAX_AMOUNT_HARD) throw new PayError('Amount galat hai', 'EAMOUNT');
    amount = round2(amount);
    const phoneClean = String(phone || '').replace(/\D/g, '').slice(0, 10);
    const all = (await this.loadGateways()).filter(g => g.enabled && g.apiKey && g.baseUrl);
    if (!all.length) throw new PayError('Abhi koi payment gateway ON nahi hai.', 'ENOGATEWAY', 503);
    let cands = all.filter(g => amount >= (Number(g.minAmount) || 1) && amount <= (Number(g.maxAmount) || 50000)).sort((a, b) => (Number(a.priority) || 100) - (Number(b.priority) || 100));
    if (!cands.length) { const mn = Math.min(...all.map(g => Number(g.minAmount) || 1)), mx = Math.max(...all.map(g => Number(g.maxAmount) || 50000)); throw new PayError(`Amount ₹${mn} se ₹${mx} ke beech hona chahiye.`, 'EAMOUNT'); }
    if (gatewayId) { const i = cands.findIndex(g => g.id === gatewayId); if (i > 0) cands.unshift(cands.splice(i, 1)[0]); }
    let lastErr = null;
    for (const g of cands) {
      const orderRef = (inferStyle(g) === 'zapupi' ? 'ZAPUPI' : 'AP') + Date.now().toString(36).toUpperCase() + crypto.randomBytes(4).toString('hex').toUpperCase();
      try {
        const redirect = returnUrl && /^https:\/\//i.test(returnUrl) || (returnUrl && /^http:\/\/(localhost|127\.0\.0\.1)/i.test(returnUrl)) ? returnUrl.slice(0, 480) : '';
        const o = await adapterFor(g).create(g, { amount, name: String(name || user.username || 'user').slice(0, 60), phone: phoneClean, redirectUrl: redirect, webhookUrl: publicBase ? `${publicBase}/api/pay/webhook/${g.id}` : '', orderRef });
        if (Math.abs(o.amount - amount) > 0.009) throw Object.assign(new Error(`Gateway ne alag amount return kiya (₹${o.amount})`), { code: 'EAMOUNT' });
        const key = safeKey(o.gatewayOrderId); const createdAt = Date.now();
        const rec = { uid, username: user.username || '', amount, payAmount: o.payAmount, gatewayId: g.id, gatewayName: g.name || '', gatewayOrderId: o.gatewayOrderId, clientOrderId: orderRef, status: 'pending', credited: false, checkoutUrl: o.checkoutUrl, qr: o.qr || '', createdAt, expiresAt: createdAt + (o.expiresIn ? o.expiresIn * 1000 : ORDER_TTL_MS) };
        if (!(await this.fb.createIfAbsent(`auto_payments/${key}`, rec))) throw new Error('Duplicate order ID gateway se aaya, dobara try karo');
        await this.fb.set(`pending_payments/${key}`, { uid, createdAt, lastCheck: 0 });
        this.fb.update(`payment_gateways/${g.id}`, { status: 'verified', statusNote: 'Asli order create hua', lastCreateOkAt: createdAt, lastCheck: createdAt }).catch(() => {});
        return { orderId: key, gatewayOrderId: o.gatewayOrderId, amount, payAmount: o.payAmount, checkoutUrl: o.checkoutUrl, qr: o.qr || '', expiresAt: rec.expiresAt, gatewayId: g.id, gatewayName: g.name || '', status: 'pending' };
      } catch (e) {
        lastErr = e;
        this.log.warn && this.log.warn(`[pay] create failed on ${g.name}: ${e.message}`);
        this.fb.push('gateway_logs', { gatewayId: g.id, ok: false, stage: 'create', message: String(e.message).slice(0, 200), ts: Date.now() }).catch(() => {});
      }
    }
    throw new PayError(lastErr ? lastErr.message : 'Order create nahi hua', lastErr && lastErr.code || 'EGATEWAY', 502);
  }

  /* ---------------- verify (+credit) ---------------- */
  async orderView(key, rec, extra = {}) {
    return { orderId: key, gatewayOrderId: rec.gatewayOrderId || key, amount: rec.amount, status: rec.status, credited: !!rec.credited, bonus: Number(rec.bonus) || 0, gatewayName: rec.gatewayName || '', expiresAt: rec.expiresAt || 0, ...extra };
  }
  async verifyPayment(orderId, { uid } = {}) {
    const key = safeKey(orderId); if (!key) throw new PayError('Order ID missing', 'EORDER');
    const rec = await this.fb.get(`auto_payments/${key}`);
    if (!rec) throw new PayError('Order record nahi mila', 'ENOTFOUND', 404);
    if (uid && rec.uid !== uid) throw new PayError('Ye order aapka nahi hai', 'EFORBIDDEN', 403);
    if (rec.credited === true || rec.status === 'success') return this.orderView(key, rec, { status: 'success', balance: await this._balance(rec.uid), reference: rec.reference || '', message: 'Payment already credited' });
    if (rec.status === 'crediting') return this.orderView(key, rec, { message: 'Credit process ho raha hai, thodi der baad check karo' });
    if (['amount_mismatch', 'failed'].includes(rec.status)) return this.orderView(key, rec, { status: 'failed', message: rec.note || 'Order failed' });
    const g = await this.loadGateway(rec.gatewayId);
    if (!g || !g.apiKey) return this.orderView(key, rec, { status: 'error', message: 'Gateway configuration nahi mili. Admin se contact karo.' });
    let v;
    try { v = await adapterFor(g).verify(g, rec.gatewayOrderId || key); }
    catch (e) { this.fb.push('gateway_logs', { gatewayId: g.id, ok: false, stage: 'verify', message: String(e.message).slice(0, 200), ts: Date.now() }).catch(() => {}); return this.orderView(key, rec, { status: 'error', message: e.message }); }
    this.fb.update(`pending_payments/${key}`, { lastCheck: Date.now() }).catch(() => {});
    if (v.state === 'paid') {
      const got = v.amount;
      if (got != null && Math.abs(got - rec.amount) > 0.01 && Math.abs(got - (rec.payAmount || rec.amount)) > 0.01) {
        await this.fb.update(`auto_payments/${key}`, { status: 'amount_mismatch', needsReview: true, note: `Gateway amount ₹${got} order amount ₹${rec.amount} se match nahi hua`, gatewayAmount: got });
        await this.fb.remove(`pending_payments/${key}`).catch(() => {});
        return this.orderView(key, rec, { status: 'failed', message: 'Paid amount order se match nahi hua. Admin se contact karo.' });
      }
      if (got == null && this.requireGwAmount) return this.orderView(key, rec, { status: 'error', message: 'Gateway ne amount confirm nahi kiya, credit roka gaya' });
      return this.creditOrder(key, rec, { reference: v.reference || '', amountVerified: got != null });
    }
    if (v.state === 'expired') { await this._finish(key, rec, 'expired'); return this.orderView(key, rec, { status: 'expired', message: 'Payment time expire ho gaya.' }); }
    if (v.state === 'failed') { await this._finish(key, rec, 'failed'); return this.orderView(key, rec, { status: 'failed', message: 'Gateway ne payment fail bataya.' }); }
    if (v.state === 'unauthorized') return this.orderView(key, rec, { status: 'error', message: 'Gateway API key galat hai. Admin se contact karo.' });
    if (v.state === 'error' || v.state === 'unknown' || v.state === 'notfound') return this.orderView(key, rec, { status: 'error', message: v.message || 'Gateway se sahi jawab nahi mila' });
    return this.orderView(key, rec, { status: 'pending', message: 'Payment abhi receive nahi hui' });
  }
  async _finish(key, rec, status) {
    await this.fb.transaction(`auto_payments/${key}`, (c) => (c && !c.credited && c.status !== 'success' && c.status !== 'crediting') ? { ...c, status } : undefined);
    await this.fb.remove(`pending_payments/${key}`).catch(() => {});
  }
  async _bonusOf(key) { try { return Number(await this.fb.get(`auto_payments/${key}/bonus`)) || 0; } catch (e) { return 0; } }
  async _balance(uid) { try { return Number(await this.fb.get(`users/${uid}/balance`)) || 0; } catch (e) { return 0; } }

  /** exactly-once credit. Step 1 atomically claims the order (pending -> crediting); only the winner touches the wallet. */
  async creditOrder(key, rec, { reference, amountVerified }) {
    const claim = await this.fb.transaction(`auto_payments/${key}`, (c) => {
      if (!c || c.credited === true || ['success', 'crediting', 'amount_mismatch'].includes(c.status)) return undefined;
      return { ...c, status: 'crediting', creditingAt: Date.now() };
    });
    if (!claim.committed) { const cur = await this.fb.get(`auto_payments/${key}`); return this.orderView(key, cur || rec, { status: cur && (cur.credited || cur.status === 'success') ? 'success' : 'pending', balance: await this._balance(rec.uid), message: 'Payment already processed' }); }
    const amount = round2(rec.amount); let balanceApplied = false;
    try {
      await this.fb.transaction(`users/${rec.uid}/balance`, (cur) => round2((Number(cur) || 0) + amount));
      balanceApplied = true;
      let bonus = 0;
      try {
        const s = (await this.fb.get('payment_settings')) || {};
        if (s.bonusEnabled && Number(s.bonusPct) > 0 && amount >= (Number(s.bonusMin) || 0)) {
          bonus = Math.round(amount * Number(s.bonusPct)) / 100;
          if (bonus > 0) {
            await this.fb.transaction(`users/${rec.uid}/balance`, (cur) => round2((Number(cur) || 0) + bonus));
            await this.fb.set(`users/${rec.uid}/transactions/bonus_${key}`, { type: 'Bonus', amount: bonus, description: `Deposit bonus ${s.bonusPct}% on ₹${amount}`, source: 'bonus', ts: Date.now(), date: nowIN() });
          }
        }
      } catch (e) { this.log.warn && this.log.warn('[pay] bonus failed: ' + e.message); }
      await this.fb.set(`users/${rec.uid}/transactions/dep_${key}`, { type: 'Deposit', amount, description: `Auto Payment Deposit (UPI) - ${key}`, source: 'gateway', orderId: key, ts: Date.now(), date: nowIN() });
      await this.fb.update(`auto_payments/${key}`, { status: 'success', credited: true, paidAt: Date.now(), creditedAt: Date.now(), reference, amountVerified: !!amountVerified, bonus });
      await this.fb.remove(`pending_payments/${key}`).catch(() => {});
      if (this.notify) this.notify.deposit(key, { ...rec, amount }, bonus).catch(() => {}); // channel alert, never blocks the credit
    } catch (e) {
      if (!balanceApplied) { // definite failure before any money moved -> release the claim so it can be retried
        await this.fb.transaction(`auto_payments/${key}`, (c) => c && c.status === 'crediting' && !c.credited ? { ...c, status: 'pending', creditingAt: null } : undefined).catch(() => {});
      } else { await this.fb.update(`auto_payments/${key}`, { needsReview: true, note: 'Balance add ho gaya par record finalize nahi hua: ' + e.message }).catch(() => {}); }
      throw new PayError('Credit fail: ' + e.message, 'ECREDIT', 500);
    }
    return this.orderView(key, { ...rec, status: 'success', credited: true }, { status: 'success', credited: true, bonus: await this._bonusOf(key), balance: await this._balance(rec.uid), reference, message: 'Payment verified, balance add ho gaya' });
  }

  async cancelPayment(orderId, uid) {
    const key = safeKey(orderId); const rec = await this.fb.get(`auto_payments/${key}`);
    if (!rec) throw new PayError('Order record nahi mila', 'ENOTFOUND', 404);
    if (rec.uid !== uid) throw new PayError('Ye order aapka nahi hai', 'EFORBIDDEN', 403);
    const r = await this.fb.transaction(`auto_payments/${key}`, (c) => c && c.status === 'pending' && !c.credited ? { ...c, status: 'cancelled', cancelledAt: Date.now() } : undefined);
    return { orderId: key, status: r.committed ? 'cancelled' : r.value && r.value.status };
  }

  /* ---------------- background reconciler: credits confirmed payments even if the user closed the page ---------------- */
  async reconcileOnce(limit = 20) {
    const pend = (await this.fb.get('pending_payments')) || {}; const now = Date.now(); let checked = 0, credited = 0;
    for (const [key, p] of Object.entries(pend)) {
      if (checked >= limit) break;
      const age = now - (p.createdAt || 0);
      if (age > RECONCILE_WINDOW_MS) { await this._finish(key, null, 'expired').catch(() => {}); continue; }
      const gap = age < 10 * 60000 ? 15000 : 120000; if (now - (p.lastCheck || 0) < gap) continue;
      checked++;
      try { const r = await this.verifyPayment(key); if (r.status === 'success' && r.message === 'Payment verified, balance add ho gaya') credited++; } catch (e) { this.log.warn && this.log.warn(`[reconcile] ${key}: ${e.message}`); }
    }
    return { checked, credited };
  }
  startReconciler(ms = 20000) {
    if (this._t) return; let busy = false;
    this._t = setInterval(async () => { if (busy || !this.fb.configured()) return; busy = true; try { await this.reconcileOnce(); } catch (e) { this.log.warn && this.log.warn('[reconcile] ' + e.message); } finally { busy = false; } }, ms);
    this._t.unref && this._t.unref();
  }
  stopReconciler() { clearInterval(this._t); this._t = null; }
}

module.exports = { Payments, PayError, safeKey };
};

/* ===================== lib/notify.js ===================== */
__mods['notify'] = function (module, exports, require) {
// Telegram channel alerts: deposit / key purchase / new reseller / referral / signup.
// - Bot token + chat id live ONLY on the server (Firebase nodes notify_secrets / notify_config, both locked by rules).
// - Keys are NEVER sent to the channel (always shown as hidden).
// - Messages are built from database records, never from text sent by a browser, so nobody can spam fake alerts.
const { safeRequest } = require('./netguard');

const EVENTS = ['deposit', 'purchase', 'reseller', 'referral', 'commission', 'signup'];
const DEFAULTS = {
  enabled: false, chatId: '', channelUrl: '', siteUrl: '', brand: '𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩',
  footer: '💎 Premium Panel Store • Trusted • Instant Delivery',
  userMode: 'mask', silent: false, minDeposit: 0,
  siteBtnText: '🛒 Buy on My Website', channelBtnText: '📢 Join Our Channel',
  events: { deposit: true, purchase: true, reseller: true, referral: true, commission: true, signup: true }
};
const esc = (t) => String(t == null ? '' : t).replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
const inr = (n) => '₹' + (Number(n) || 0).toLocaleString('en-IN', { minimumFractionDigits: 0, maximumFractionDigits: 2 });
const nowIN = () => new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata', day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: true }) + ' IST';
const httpsUrl = (u) => { u = String(u || '').trim(); return /^https:\/\/[^\s]+$/i.test(u) ? u.slice(0, 500) : ''; };
const LINE = '━━━━━━━━━━━━━━━━━━';

function maskName(n) { n = String(n || 'user'); if (n.length <= 2) return n[0] + '*'; if (n.length <= 4) return n[0] + '***'; return n.slice(0, 2) + '*'.repeat(Math.min(5, n.length - 3)) + n.slice(-1); }

class Notifier {
  constructor(fb, env = process.env, log = console) {
    this.fb = fb; this.env = env; this.log = log;
    const testBase = env.NODE_ENV !== 'production' && env.TELEGRAM_API_BASE;
    this.tgBase = String(testBase || 'https://api.telegram.org').replace(/\/$/, '');
    this.tgHosts = new Set([new URL(this.tgBase).hostname.toLowerCase()]);
    this._cfg = null; this._cfgAt = 0; this._t = null; this._fails = new Map();
  }

  /* ---------- config ---------- */
  async loadConfig(force) {
    if (!force && this._cfg && Date.now() - this._cfgAt < 15000) return this._cfg;
    const [c, tok] = await Promise.all([this.fb.get('notify_config'), this.fb.get('notify_secrets/botToken')]);
    const cfg = { ...DEFAULTS, ...(c || {}), events: { ...DEFAULTS.events, ...((c || {}).events || {}) }, botToken: String(tok || '') };
    this._cfg = cfg; this._cfgAt = Date.now(); return cfg;
  }
  publicConfig(cfg) { const { botToken, ...rest } = cfg; return { ...rest, tokenSet: !!botToken, tokenHint: botToken ? '••••' + botToken.slice(-4) : '' }; }
  async saveConfig(input = {}) {
    const old = await this.loadConfig(true); const errs = [];
    const chatId = String(input.chatId == null ? old.chatId : input.chatId).trim();
    if (chatId && !/^(@[A-Za-z0-9_]{4,64}|-?\d{5,20})$/.test(chatId)) errs.push('Channel ID galat: @channelusername ya -100xxxxxxxxxx format me daalo');
    const channelUrl = input.channelUrl == null ? old.channelUrl : String(input.channelUrl).trim();
    const siteUrl = input.siteUrl == null ? old.siteUrl : String(input.siteUrl).trim();
    if (channelUrl && !httpsUrl(channelUrl)) errs.push('Channel link https:// se start hona chahiye (jaise https://t.me/yourchannel)');
    if (siteUrl && !httpsUrl(siteUrl)) errs.push('Website link https:// se start hona chahiye');
    const newTok = String(input.botToken || '').trim();
    if (newTok && !/^\d{5,15}:[A-Za-z0-9_-]{30,60}$/.test(newTok)) errs.push('Bot token ka format galat hai (BotFather wala token paste karo)');
    if (errs.length) { const e = new Error(errs.join('. ')); e.code = 'EVALIDATION'; e.status = 400; throw e; }
    const ev = {}; for (const k of EVENTS) ev[k] = input.events && k in input.events ? !!input.events[k] : old.events[k];
    const rec = {
      enabled: input.enabled == null ? !!old.enabled : !!input.enabled, chatId, channelUrl, siteUrl,
      brand: String(input.brand == null ? old.brand : input.brand).trim().slice(0, 40) || DEFAULTS.brand,
      footer: String(input.footer == null ? old.footer : input.footer).trim().slice(0, 160),
      userMode: ['mask', 'full', 'hide'].includes(input.userMode) ? input.userMode : old.userMode,
      silent: input.silent == null ? !!old.silent : !!input.silent,
      minDeposit: Math.max(0, Number(input.minDeposit == null ? old.minDeposit : input.minDeposit) || 0),
      siteBtnText: String(input.siteBtnText == null ? old.siteBtnText : input.siteBtnText).trim().slice(0, 40) || DEFAULTS.siteBtnText,
      channelBtnText: String(input.channelBtnText == null ? old.channelBtnText : input.channelBtnText).trim().slice(0, 40) || DEFAULTS.channelBtnText,
      events: ev, updatedAt: Date.now()
    };
    if (newTok) await this.fb.set('notify_secrets/botToken', newTok); // secret first
    await this.fb.set('notify_config', rec);
    // public, browser-readable bits only (links + name). No token / chat id here.
    await this.fb.set('site_settings/channel', { channelUrl, siteUrl, brand: rec.brand, updatedAt: rec.updatedAt });
    this._cfg = null; return this.publicConfig(await this.loadConfig(true));
  }

  /* ---------- Telegram ---------- */
  async tg(token, method, payload) {
    if (!token) throw Object.assign(new Error('Bot token set nahi hai'), { code: 'ENOTOKEN' });
    let r;
    try { r = await safeRequest({ url: `${this.tgBase}/bot${token}/${method}`, method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload || {}), timeoutMs: 15000, allowedHosts: this.tgHosts }); }
    catch (e) { throw Object.assign(new Error('Telegram se connect nahi hua: ' + String(e.message).replace(token, '***')), { code: 'ETGNET' }); }
    let j = null; try { j = JSON.parse(r.text); } catch (e) {}
    if (!j || !j.ok) {
      const d = (j && j.description) || ('HTTP ' + r.status);
      const hint = /chat not found/i.test(d) ? ' — Channel ID galat hai ya bot channel me add nahi hai' : /not enough rights|administrator|forbidden/i.test(d) ? ' — Bot ko channel me Admin banao (Post messages permission)' : /unauthorized/i.test(d) ? ' — Bot token galat hai' : '';
      throw Object.assign(new Error(String(d).replace(token, '***') + hint), { code: 'ETG', retryAfter: j && j.parameters && j.parameters.retry_after });
    }
    return j.result;
  }
  buttons(cfg) {
    const row = []; const s = httpsUrl(cfg.siteUrl), c = httpsUrl(cfg.channelUrl);
    if (s) row.push({ text: cfg.siteBtnText, url: s }); if (c) row.push({ text: cfg.channelBtnText, url: c });
    return row.length ? { inline_keyboard: [row] } : undefined;
  }
  who(cfg, name) { return cfg.userMode === 'hide' ? 'Hidden User' : cfg.userMode === 'full' ? esc(name || 'user') : esc(maskName(name)); }

  /* ---------- message templates (HTML, premium look) ---------- */
  render(event, d, cfg) {
    const head = (emoji, title) => `${emoji} <b>${title}</b> ${emoji}\n${LINE}\n`;
    const foot = `${LINE}\n${esc(cfg.footer)}\n🕒 ${nowIN()}\n<b>${esc(cfg.brand)}</b>`;
    const u = this.who(cfg, d.username);
    let body;
    switch (event) {
      case 'deposit':
        body = head('💰', 'NEW DEPOSIT RECEIVED') + `👤 <b>User:</b> ${u}\n💵 <b>Amount:</b> <b>${inr(d.amount)}</b>\n` + (d.bonus > 0 ? `🎁 <b>Bonus:</b> ${inr(d.bonus)}\n` : '') + `🏦 <b>Method:</b> UPI${d.gatewayName ? ' • ' + esc(d.gatewayName) : ''}\n✅ <b>Status:</b> Verified &amp; Credited\n`; break;
      case 'purchase':
        body = head('🔑', 'NEW KEY SOLD') + `👤 <b>Buyer:</b> ${u}\n📦 <b>Product:</b> ${esc(d.product)}\n⏱ <b>Plan:</b> ${esc(d.duration)}\n🔢 <b>Quantity:</b> ${esc(d.qty || 1)}\n💳 <b>Paid:</b> <b>${inr(d.total)}</b>\n🔐 <b>Key:</b> <tg-spoiler>●●●●●●●●●●●●</tg-spoiler> <i>(hidden for security)</i>\n` + (d.source === 'api' ? '🔌 <b>Via:</b> Reseller API\n' : ''); break;
      case 'reseller':
        body = head('👑', 'NEW RESELLER JOINED') + `👤 <b>User:</b> ${u}\n🏅 <b>Rank:</b> Reseller (special rates unlocked)\n` + (d.via ? `🚀 <b>Via:</b> ${esc({ upgrade: 'Wallet Upgrade', free: 'Free Referral Reward', admin: 'Admin Promotion', referral: 'Referrer Promotion' }[d.via] || d.via)}\n` : ''); break;
      case 'referral':
        body = head('🤝', 'NEW REFERRAL') + `👤 <b>New Member:</b> ${u}\n🔗 <b>Invited by:</b> ${cfg.userMode === 'hide' ? 'Hidden User' : cfg.userMode === 'full' ? esc(d.referrer) : esc(maskName(d.referrer))}\n🎉 <i>Community is growing!</i>\n`; break;
      case 'commission':
        body = head('🎁', 'REFERRAL COMMISSION') + `🔗 <b>Earned by:</b> ${cfg.userMode === 'hide' ? 'Hidden User' : cfg.userMode === 'full' ? esc(d.referrer) : esc(maskName(d.referrer))}\n💵 <b>Commission:</b> <b>${inr(d.commission)}</b>\n📈 <b>Rate:</b> ${esc(d.pct)}%\n`; break;
      case 'signup':
        body = head('🆕', 'NEW MEMBER') + `👤 <b>User:</b> ${u}\n🎊 <i>Welcome to ${esc(cfg.brand)}!</i>\n`; break;
      default: body = head('📣', 'ANNOUNCEMENT') + esc(d.text || '') + '\n';
    }
    return body + foot;
  }

  /* ---------- sending ---------- */
  /** returns { sent, skipped?, error? }. dedupe: string key -> sent at most once (claimed in notify_sent). Never throws. */
  async send(event, data, { dedupe, force, cfgOverride } = {}) {
    let claimed = false;
    try {
      const cfg = cfgOverride || await this.loadConfig();
      if (!force && (!cfg.enabled || !cfg.events[event])) return { sent: false, skipped: 'disabled' };
      if (!cfg.botToken || !cfg.chatId) return { sent: false, skipped: 'not_configured' };
      if (event === 'deposit' && !force && Number(data.amount) < Number(cfg.minDeposit || 0)) return { sent: false, skipped: 'below_min' };
      if (dedupe) { if (!(await this.fb.createIfAbsent(`notify_sent/${String(dedupe).replace(/[.#$\[\]\/]/g, '_').slice(0, 120)}`, { ts: Date.now(), event }))) return { sent: false, skipped: 'duplicate' }; claimed = true; }
      const payload = { chat_id: cfg.chatId, text: this.render(event, data, cfg), parse_mode: 'HTML', disable_web_page_preview: true, disable_notification: !!cfg.silent };
      const kb = this.buttons(cfg); if (kb) payload.reply_markup = kb;
      let res;
      try { res = await this.tg(cfg.botToken, 'sendMessage', payload); }
      catch (e) { if (e.code === 'ETG' && e.retryAfter && e.retryAfter <= 10) { await new Promise((r) => setTimeout(r, e.retryAfter * 1000 + 200)); res = await this.tg(cfg.botToken, 'sendMessage', payload); } else throw e; }
      this.fb.push('notify_logs', { event, ok: true, msgId: res && res.message_id, ts: Date.now() }).catch(() => {});
      return { sent: true, messageId: res && res.message_id };
    } catch (e) {
      if (claimed) await this.fb.remove(`notify_sent/${String(dedupe).replace(/[.#$\[\]\/]/g, '_').slice(0, 120)}`).catch(() => {}); // allow a retry later
      this.log.warn && this.log.warn(`[notify] ${event} failed: ${e.message}`);
      this.fb.push('notify_logs', { event, ok: false, message: String(e.message).slice(0, 200), ts: Date.now() }).catch(() => {});
      return { sent: false, error: e.message };
    }
  }
  /** admin free-text post to the channel (keeps the premium footer + buttons) */
  async broadcast(text) {
    text = String(text || '').trim(); if (!text) throw Object.assign(new Error('Message khali hai'), { code: 'EVALIDATION', status: 400 });
    if (text.length > 1500) throw Object.assign(new Error('Message 1500 characters se chhota rakho'), { code: 'EVALIDATION', status: 400 });
    const r = await this.send('broadcast', { text }, { force: true });
    if (!r.sent) throw Object.assign(new Error(r.error || (r.skipped === 'not_configured' ? 'Pehle Bot token aur Channel ID save karo' : 'Message nahi gaya')), { code: 'ETG', status: 502 });
    return r;
  }
  async recentLogs(n = 30) { const l = (await this.fb.query('notify_logs', { orderBy: '$key', limitToLast: n })) || {}; return Object.values(l).sort((a, b) => b.ts - a.ts); }

  /** admin "Send test": verifies the token (getMe), the channel (getChat) and posts a sample message. */
  async test(event = 'deposit') {
    const cfg = await this.loadConfig(true); const out = { steps: [] };
    if (!cfg.botToken) throw Object.assign(new Error('Pehle Bot token save karo'), { code: 'ENOTOKEN', status: 400 });
    if (!cfg.chatId) throw Object.assign(new Error('Pehle Channel ID save karo'), { code: 'ENOCHAT', status: 400 });
    const me = await this.tg(cfg.botToken, 'getMe', {}); out.bot = '@' + me.username; out.steps.push('Bot OK: @' + me.username);
    const chat = await this.tg(cfg.botToken, 'getChat', { chat_id: cfg.chatId }); out.chat = chat.title || chat.username || String(chat.id); out.steps.push('Channel mila: ' + out.chat);
    const sample = { deposit: { username: 'aryan_demo', amount: 500, bonus: 50, gatewayName: 'ZapUPI' }, purchase: { username: 'aryan_demo', product: 'Free Fire Panel', duration: '7 Days', qty: 1, total: 299 }, reseller: { username: 'aryan_demo', via: 'upgrade' }, referral: { username: 'new_member', referrer: 'aryan_demo' }, commission: { referrer: 'aryan_demo', commission: 15, pct: 5 }, signup: { username: 'new_member' } };
    const r = await this.send(EVENTS.includes(event) ? event : 'deposit', sample[event] || sample.deposit, { force: true, cfgOverride: cfg });
    if (!r.sent) throw Object.assign(new Error(r.error || 'Test message nahi gaya'), { code: 'ETG', status: 502 });
    out.steps.push('Sample message channel me bhej diya'); out.sent = true; return out;
  }

  /* ---------- events ---------- */
  deposit(key, rec, bonus) { return this.send('deposit', { username: rec.username, amount: rec.amount, bonus, gatewayName: rec.gatewayName }, { dedupe: 'dep_' + key }); }

  async orderAlert(key, o) {
    await this.send('purchase', { username: o.username, product: o.product, duration: o.duration, qty: o.qty, total: o.total, source: o.source }, { dedupe: 'ord_' + key });
    if (o.source === 'web' && o.uid) { // browser pays the referrer commission on web purchases -> announce it too
      const [u, rs] = await Promise.all([this.fb.get(`users/${o.uid}`), this.fb.get('site_settings/reseller_upgrade')]);
      const pct = Number(rs && rs.commissionPct != null ? rs.commissionPct : 1);
      if (u && u.referredBy && pct > 0) {
        const ref = await this.fb.get(`users/${u.referredBy}/username`);
        const commission = Math.round((Number(o.total) || 0) * pct) / 100;
        if (commission > 0) await this.send('commission', { referrer: ref || 'user', commission, pct }, { dedupe: 'com_' + key });
      }
    }
  }
  /** polls new orders (push keys are time-ordered) and announces them once. Starts from "now" the first time. */
  async pollOrders() {
    const cfg = await this.loadConfig(); const last = await this.fb.get('notify_state/lastOrderKey');
    const recent = (await this.fb.query('orders', { orderBy: '$key', limitToLast: 40 })) || {}; const keys = Object.keys(recent).sort();
    if (!keys.length) return { processed: 0 };
    if (!last) { await this.fb.set('notify_state/lastOrderKey', keys[keys.length - 1]); return { processed: 0, init: true }; }
    let processed = 0;
    for (const k of keys) {
      if (k <= last) continue;
      const o = recent[k]; if (!o || typeof o !== 'object') { await this.fb.set('notify_state/lastOrderKey', k); continue; }
      if (cfg.enabled && cfg.botToken && cfg.chatId) {
        const r = await this.orderAlert(k, o).then(() => null, (e) => e);
        const f = (this._fails.get(k) || 0) + 1;
        if (r && f < 3) { this._fails.set(k, f); break; } // retry on next poll, keep order
        this._fails.delete(k);
      }
      await this.fb.set('notify_state/lastOrderKey', k); processed++;
    }
    return { processed };
  }
  /** browser pings (signup / reseller). We re-read the database and only announce real, not-yet-announced facts. */
  async clientEvent(type, uid, via) {
    uid = String(uid || ''); if (!/^[A-Za-z0-9_\-]{1,100}$/.test(uid)) return { sent: false, skipped: 'bad_uid' };
    const u = await this.fb.get(`users/${uid}`); if (!u || typeof u !== 'object') return { sent: false, skipped: 'no_user' };
    if (type === 'signup') {
      if (!u.joinedAt || Date.now() - Number(u.joinedAt) > 15 * 60000) return { sent: false, skipped: 'not_new' };
      const r = await this.send('signup', { username: u.username }, { dedupe: 'su_' + uid });
      if (u.referredBy && /^[A-Za-z0-9_\-]{1,100}$/.test(String(u.referredBy)) && u.referredBy !== uid) { const rn = await this.fb.get(`users/${u.referredBy}/username`); if (rn) await this.send('referral', { username: u.username, referrer: rn }, { dedupe: 'rf_' + uid }); }
      return r;
    }
    if (type === 'reseller') {
      if (String(u.role).toLowerCase() !== 'reseller') return { sent: false, skipped: 'not_reseller' };
      return this.send('reseller', { username: u.username, via: ['upgrade', 'free', 'admin', 'referral'].includes(via) ? via : '' }, { dedupe: 'rs_' + uid });
    }
    return { sent: false, skipped: 'unknown_event' };
  }

  startWatcher(ms = 10000) {
    if (this._t) return; let busy = false;
    this._t = setInterval(async () => { if (busy || !this.fb.configured()) return; busy = true; try { await this.pollOrders(); } catch (e) { this.log.warn && this.log.warn('[notify] poll: ' + e.message); } finally { busy = false; } }, ms);
    this._t.unref && this._t.unref();
  }
  stopWatcher() { clearInterval(this._t); this._t = null; }
}
module.exports = { Notifier, EVENTS, DEFAULTS, maskName };
};

/* ===================== public/index.html ===================== */
var INDEX_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta name="api-base" content=""><!-- khali = same site par backend. Backend alag URL par ho to yahan https://your-backend.onrender.com -->
<meta charset="utf-8"/>
<meta content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no, viewport-fit=cover" name="viewport"/>
<title>𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩</title>
<link rel="icon" type="image/webp" href="data:image/webp;base64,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">
<link rel="apple-touch-icon" href="data:image/webp;base64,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"/>
<link href="https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;500;600;700;800&amp;display=swap" rel="stylesheet"/>
<link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css" rel="stylesheet"/>
<style>
        :root {
            --bg-color: #0b0a12;
            --card-bg: rgba(20, 18, 31, 0.7);
            --card-border: rgba(30, 167, 255, 0.14);
            --neon-pink: #19b5ff;
            --neon-purple: #1e90ff;
            --neon-cyan: #00f0ff;
            --text-main: #ffffff;
            --text-muted: #8a8f9e;
            --success: #00ff66;
            --error: #ff2a5f;
            --sidebar-bg: #0f0e17;
            --warning-bg: rgba(255, 170, 0, 0.05);
            --warning-border: rgba(255, 170, 0, 0.3);
            --warning-text: #ffaa00;
        }

        * {
            margin: 0; padding: 0; box-sizing: border-box;
            font-family: 'Poppins', sans-serif;
            -webkit-tap-highlight-color: transparent;
        }

        html, body {
            width: 100%; max-width: 100vw; overflow-x: hidden;
            background-color: var(--bg-color); color: var(--text-main);
            min-height: 100vh;
        }

        .hidden { display: none !important; }
        
        .glass {
            background: var(--card-bg);
            backdrop-filter: blur(20px);
            -webkit-backdrop-filter: blur(20px);
            border: 1px solid var(--card-border);
            border-radius: 16px;
            transition: all 0.3s ease;
        }

        .clickable-card {
            cursor: pointer;
            transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
        }
        .clickable-card:active, .clickable-card.clicked-active {
            border-color: var(--neon-cyan) !important;
            box-shadow: 0 0 20px rgba(0, 240, 255, 0.4) !important;
            transform: scale(0.98);
        }

        #loader {
            position: fixed; top: 0; left: 0; width: 100%; height: 100%;
            background: #020204; z-index: 9999;
            display: flex; justify-content: center; align-items: center; flex-direction: column;
        }
        .spinner {
            width: 50px; height: 50px; border: 4px solid rgba(30, 167, 255, 0.1);
            border-top-color: var(--neon-purple); border-radius: 50%; animation: spin 1s linear infinite;
        }
        @keyframes spin { 100% { transform: rotate(360deg); } }

        #toast-container { position: fixed; bottom: 25px; left: 50%; transform: translateX(-50%); z-index: 10000; display: flex; flex-direction: column; gap: 10px; width: 90%; max-width: 400px; }
        .toast { padding: 14px 20px; border-radius: 12px; color: white; font-weight: 600; font-size: 13px; background: rgba(15,15,25,0.9); border-left: 4px solid var(--neon-purple); animation: slideUp 0.3s cubic-bezier(0.175, 0.885, 0.32, 1.275) forwards; display: flex; align-items: center; gap: 12px; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }
        .toast.error { border-left-color: var(--error); }
        @keyframes slideUp { from { opacity: 0; transform: translateY(30px); } to { opacity: 1; transform: translateY(0); } }

        
        .input-group { margin-bottom: 16px; width: 100%; position: relative; }
        .input-group input, .custom-select {
            width: 100%; padding: 0 16px; height: 50px; background: rgba(255,255,255,0.03);
            border: 1px solid rgba(255,255,255,0.08); border-radius: 12px; color: white;
            outline: none; transition: 0.3s; font-size: 14px;
        }
        .input-group input:focus, .custom-select:focus { border-color: var(--neon-purple); box-shadow: 0 0 10px rgba(30, 167, 255, 0.2); }
        
        .btn {
            width: 100%; height: 50px; border-radius: 12px; border: none; font-weight: 700;
            text-transform: uppercase; letter-spacing: 1px; cursor: pointer; transition: 0.3s;
            display: inline-flex; justify-content: center; align-items: center; gap: 8px; font-size: 14px;
        }
        .btn-primary { background: linear-gradient(90deg, var(--neon-purple), var(--neon-pink)); color: white; }
        


        /* ===== PREMIUM AUTH (LOGIN / REGISTER) + SECURITY LOADER ===== */
        #loader { background: radial-gradient(circle at 50% 40%, #140c26 0%, #05040b 70%); }
        .sv-card { width: min(88vw, 340px); padding: 34px 28px 30px; border-radius: 26px; text-align: center;
            background: linear-gradient(180deg, rgba(24,18,44,.94), rgba(12,10,24,.94));
            border: 1px solid rgba(120,80,220,.35); box-shadow: 0 0 60px rgba(140,60,255,.25); animation: svIn .5s ease both; }
        @keyframes svIn { from { opacity: 0; transform: scale(.94); } to { opacity: 1; transform: scale(1); } }
        @keyframes svSpin { to { transform: rotate(360deg); } }
        .sv-title { font-size: 20px; font-weight: 800; letter-spacing: 4px; line-height: 1.35; color: #ffd42a; text-transform: uppercase; text-shadow: 0 0 14px rgba(255,212,42,.55); }
        .sv-ring-wrap { width: 96px; height: 96px; margin: 28px auto 24px; }
        .sv-ring { width: 100%; height: 100%; animation: svSpin 1.2s linear infinite; }
        .sv-ring .sv-track { fill: none; stroke: rgba(60,40,120,.55); stroke-width: 7; }
        .sv-ring .sv-arc { fill: none; stroke: url(#svGrad); stroke-width: 7; stroke-linecap: round; stroke-dasharray: 150 264; }
        .sv-text { font-family: 'Courier New', monospace; font-size: 13px; letter-spacing: 1.5px; color: #8f86b8; margin-bottom: 18px; }
        .sv-bar { height: 6px; border-radius: 6px; background: rgba(60,40,120,.45); overflow: hidden; }
        .sv-bar span { display: block; height: 100%; width: 45%; border-radius: 6px; background: linear-gradient(90deg, #a020f0, #ffd42a); animation: svBar 1.5s ease-in-out infinite; }
        @keyframes svBar { 0% { transform: translateX(-100%); } 100% { transform: translateX(230%); } }

        #auth-screen { position: relative; min-height: 100vh; min-height: 100dvh; display: flex; justify-content: center; align-items: center; padding: 24px 16px; overflow: hidden;
            background: radial-gradient(circle at 15% 10%, rgba(140,40,255,.35), transparent 40%), radial-gradient(circle at 90% 90%, rgba(255,160,0,.16), transparent 35%), #05040b; }
        .lm-streak { position: absolute; height: 2px; width: 220px; background: linear-gradient(90deg, transparent, #b44dff, transparent); opacity: .55; transform: rotate(-30deg); pointer-events: none; }
        .lm-streak.s1 { top: 6%; left: -40px; }
        .lm-streak.s2 { top: 22%; right: -60px; width: 260px; transform: rotate(-25deg); }
        .lm-streak.s3 { bottom: 14%; left: -50px; transform: rotate(-35deg); }
        .lm-dot { position: absolute; width: 4px; height: 4px; border-radius: 50%; background: #c48bff; box-shadow: 0 0 10px #c48bff; opacity: .8; pointer-events: none; }

        .lm-card { position: relative; z-index: 1; width: min(92vw, 400px); padding: 34px 26px 26px; text-align: center; border-radius: 28px;
            background: linear-gradient(180deg, rgba(14,12,26,.96), rgba(8,7,16,.96));
            border: 1.5px solid #9b3dff; box-shadow: 0 0 22px rgba(170,50,255,.55), 0 0 60px rgba(170,50,255,.2), inset 0 0 25px rgba(170,50,255,.08); }
        .lm-card::after { content: ''; position: absolute; left: 14%; right: 14%; bottom: -1.5px; height: 3px; border-radius: 3px;
            background: linear-gradient(90deg, transparent, #ffd42a, transparent); box-shadow: 0 0 14px rgba(255,212,42,.8); }

        .lm-crown-ring { position: relative; width: 104px; height: 104px; margin: 0 auto 14px; border-radius: 50%; display: flex; align-items: center; justify-content: center;
            background: radial-gradient(circle, rgba(255,212,42,.08), transparent 70%); }
        .lm-crown-ring::before { content: ''; position: absolute; inset: 0; border-radius: 50%; border: 2px dashed #ffd42a; box-shadow: 0 0 18px rgba(255,212,42,.45); animation: svSpin 20s linear infinite; }
        .lm-crown { font-size: 50px; filter: drop-shadow(0 0 12px rgba(255,190,0,.6)); }

        .lm-brand { font-size: 38px; font-weight: 800; letter-spacing: 2px; line-height: 1.1; }
        .lm-brand .g { background: linear-gradient(90deg, #00e5ff, #3d8bff); -webkit-background-clip: text; background-clip: text; color: transparent; filter: drop-shadow(0 0 10px rgba(0,229,255,.5)); }
        .lm-brand .m { background: linear-gradient(90deg, #ffd42a, #ff8a00 60%, #ff2fa0); -webkit-background-clip: text; background-clip: text; color: transparent; filter: drop-shadow(0 0 10px rgba(255,200,0,.45)); }
        .lm-sub { font-size: 12px; letter-spacing: 6px; color: #b9a6ff; margin: 8px 0 26px; font-weight: 500; text-transform: uppercase; }

        .lm-field { position: relative; margin-bottom: 16px; text-align: left; }
        .lm-field > i { position: absolute; left: 18px; top: 50%; transform: translateY(-50%); color: #d9ccff; font-size: 17px; pointer-events: none; }
        .lm-field input { width: 100%; height: 56px; padding: 0 18px 0 56px; background: rgba(6,5,14,.9); border: 1.5px solid rgba(130,70,255,.75); border-radius: 16px;
            color: #fff; font-size: 15px; font-family: 'Poppins', sans-serif; outline: none; transition: .25s; box-shadow: inset 0 0 12px rgba(130,70,255,.12); letter-spacing: .5px; }
        .lm-field input::placeholder { color: #a79cd0; letter-spacing: 1px; font-size: 14px; }
        .lm-field input:focus { border-color: #ffd42a; box-shadow: 0 0 0 3px rgba(255,212,42,.15), 0 0 18px rgba(255,212,42,.25); }

        .lm-btn { width: 100%; height: 58px; margin-top: 8px; border: none; border-radius: 18px; cursor: pointer; color: #fff; font-size: 18px; font-weight: 800; letter-spacing: 3px; text-transform: uppercase;
            background: linear-gradient(90deg, #9d1cff 0%, #d03bf5 45%, #ffb020 85%, #ffe21a 100%);
            box-shadow: 0 10px 30px rgba(180,50,255,.45), 0 0 20px rgba(255,200,0,.25); text-shadow: 0 2px 8px rgba(0,0,0,.25); transition: transform .15s, filter .2s; }
        .lm-btn:hover { filter: brightness(1.08); }
        .lm-btn:active { transform: scale(.98); }

        .lm-toggle { margin-top: 22px; font-size: 14px; color: #a79cd0; }
        .lm-toggle span { color: #ffd42a; font-weight: 600; cursor: pointer; margin-left: 6px; text-shadow: 0 0 10px rgba(255,212,42,.35); }
        .lm-foot { margin-top: 26px; font-size: 12px; letter-spacing: 1.5px; color: #7c4dff; text-transform: uppercase; }

        #main-app { display: none; width: 100%; }
        .navbar {
            position: fixed; top: 0; left: 0; width: 100%; height: 70px;
            display: flex; justify-content: space-between; align-items: center;
            padding: 0 20px; z-index: 999; border-bottom: 1px solid rgba(255,255,255,0.05);
            background: #0b0a12;
        }
        .nav-left { display: flex; align-items: center; gap: 15px; }
        .menu-btn { background: none; border: none; color: white; font-size: 15px; cursor: pointer; width: 34px; height: 34px; display: flex; align-items: center; justify-content: center; padding: 0; border-radius: 10px; -webkit-tap-highlight-color: transparent; }
        .menu-btn i { font-size: 15px; }
        .logo { font-weight: 800; font-size: 20px; letter-spacing: 1px; }
        .logo span { color: var(--neon-pink); }

        .sidebar {
            position: fixed; top: 0; left: -256px; width: 256px; height: 100%;
            background: #110f1a; z-index: 1001; transition: 0.4s cubic-bezier(0.25, 0.8, 0.25, 1);
            display: flex; flex-direction: column; padding: 20px 14px; box-shadow: 10px 0 40px rgba(0,0,0,0.6);
        }
        .sidebar.active { left: 0; }
        
        .sidebar-header-box {
            display: flex; align-items: center; gap: 10px; margin-bottom: 16px; position: relative; padding-right: 22px;
        }
        .sidebar-logo-icon-bg {
            width: 34px; height: 34px; flex-shrink: 0; background: linear-gradient(135deg, #a81bfd, #6e0dd0);
            border-radius: 10px; display: flex; justify-content: center; align-items: center;
            color: white; font-size: 14px; box-shadow: 0 4px 12px rgba(168,27,253,0.4);
        }
        .sidebar-header-text { display: flex; flex-direction: column; }
        .sidebar-header-title { font-weight: 700; font-size: 13px; line-height: 1.25; color: #ffffff; letter-spacing: 0.5px; }
        .sidebar-header-subtitle { font-size: 8px; font-weight: 700; color: #1ea7ff; letter-spacing: 0.8px; text-transform: uppercase; margin-top: 1px; }
        
        .sidebar-close { position: absolute; right: 0; top: 6px; background: none; border: none; color: #5f5a75; font-size: 14px; cursor: pointer; }

        .sidebar-user-card {
            background: #191627; border-radius: 12px; padding: 10px 12px;
            display: flex; align-items: center; gap: 10px; margin-bottom: 18px;
        }
        .sidebar-user-avatar {
            width: 34px; height: 34px; background: #962cff; border-radius: 10px;
            display: flex; justify-content: center; align-items: center; color: white; font-size: 14px;
        }
        .sidebar-user-info { display: flex; flex-direction: column; gap: 2px; }
        .sidebar-username-txt { font-size: 12px; font-weight: 600; color: #ffffff; }
        .sidebar-balance-txt { font-size: 13px; font-weight: 700; color: #20e77d; }

        .sidebar-menu-cat {
            font-size: 8px; font-weight: 700; color: #575270; letter-spacing: 1.2px;
            text-transform: uppercase; margin-bottom: 8px; margin-left: 6px;
        }

        .sidebar-menu-list { display: flex; flex-direction: column; gap: 5px; flex: 1; }
        
        .sidebar-item {
            display: flex; align-items: center; gap: 12px; padding: 10px 14px;
            color: #928daf; text-decoration: none; font-size: 12px; font-weight: 500;
            border-radius: 10px; cursor: pointer; transition: 0.3s;
        }
        .sidebar-item i { font-size: 13px; width: 16px; text-align: center; color: #928daf; transition: 0.3s; }
        
        .sidebar-item.active-menu {
            background: linear-gradient(90deg, #9621ff, #f21aff);
            color: #ffffff;
            font-weight: 600;
            box-shadow: 0 4px 20px rgba(150, 33, 255, 0.3);
        }
        .sidebar-item.active-menu i { color: #ffffff; }
        
        .sidebar-item:hover:not(.active-menu) {
            background: rgba(255,255,255,0.03);
            color: #ffffff;
        }
        .sidebar-item:hover:not(.active-menu) i { color: #ffffff; }
        
        .sidebar-logout-container { margin-top: auto; padding-top: 10px; }
        .sidebar-item.logout-btn {
            background: #24141e; color: #ff4a6b; justify-content: center; font-weight: 600;
        }
        .sidebar-item.logout-btn i { color: #ff4a6b; }
        .sidebar-item.logout-btn:hover { background: #321624; }
        
        .sidebar-overlay {
            position: fixed; top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(0,0,0,0.5); z-index: 1000; display: none; backdrop-filter: blur(5px);
        }
        .sidebar-overlay.active { display: block; }

        .container {
            padding: 95px 20px 30px 20px; max-width: 480px; margin: 0 auto;
            display: flex; flex-direction: column; gap: 20px;
        }

        .main-balance-box {
            border: 1px solid rgba(30, 167, 255, 0.25); border-radius: 24px;
            padding: 32px 24px; text-align: center; position: relative; overflow: hidden;
            background: linear-gradient(145deg, #18112b, #100b1e);
            box-shadow: 0 8px 32px 0 rgba(30, 167, 255, 0.15), inset 0 0 15px rgba(30, 167, 255, 0.1);
            transition: transform 0.2s cubic-bezier(0.4, 0, 0.2, 1);
        }
        .main-balance-box:active {
            transform: scale(0.99);
        }
        .main-balance-label {
            font-size: 11px; font-weight: 700; color: #b1a7cf;
            text-transform: uppercase; letter-spacing: 2px; display: block; margin-bottom: 8px;
        }
        .main-balance-val {
            font-size: 44px; font-weight: 800; color: #20e77d;
            letter-spacing: 1.5px; display: block; line-height: 1.1;
            text-shadow: 0 0 20px rgba(32, 231, 125, 0.3);
        }
        .wallet-icon-corner {
            position: absolute; top: -10px; right: -10px; 
            color: rgba(30, 167, 255, 0.08); font-size: 90px;
            transform: rotate(-15deg); pointer-events: none;
        }

        .stats-grid {
            display: grid; grid-template-columns: 1fr 1fr; gap: 15px; width: 100%;
        }
        .stat-mini-card {
            background: #14121f; border: 1px solid rgba(255,255,255,0.03);
            border-radius: 16px; padding: 20px 16px; display: flex; flex-direction: column; gap: 8px;
        }
        .stat-huge-num { font-size: 32px; font-weight: 700; color: white; line-height: 1; }
        .stat-label-text { font-size: 11px; font-weight: 600; color: var(--text-muted); text-transform: uppercase; letter-spacing: 1px; }
        
        .stat-sub-row { display: flex; justify-content: space-between; margin-top: 5px; }
        .sub-pill { font-size: 10px; font-weight: 700; padding: 3px 8px; border-radius: 6px; }
        .pill-green { background: rgba(0, 255, 102, 0.06); color: var(--success); }
        .pill-pink { background: rgba(255, 0, 127, 0.06); color: var(--neon-pink); }

        .stat-wide-card {
            grid-column: span 2; background: #14121f; border: 1px solid rgba(255,255,255,0.03);
            border-radius: 16px; padding: 22px 20px; display: flex; justify-content: space-between; align-items: center;
        }
        .stat-wide-left { display: flex; flex-direction: column; gap: 6px; }
        .wide-icon-right { color: rgba(255, 255, 255, 0.1); font-size: 24px; }

        .leaderboard-section-title {
            font-size: 12px; font-weight: 700; color: #1ea7ff;
            text-transform: uppercase; letter-spacing: 1.5px; margin: 10px 0 2px 2px;
            display: flex; align-items: center; gap: 8px;
        }
        .leaderboard-table-wrapper {
            background: #14121f; border: 1px solid rgba(255,255,255,0.03);
            border-radius: 16px; overflow: hidden; width: 100%;
        }
        .lead-row-header {
            display: grid; grid-template-columns: 1.2fr 2.5fr 2fr 1.5fr;
            padding: 14px 16px; background: rgba(0,0,0,0.2);
            border-bottom: 1px solid rgba(255,255,255,0.03);
            font-size: 11px; font-weight: 700; color: #1ea7ff; text-transform: uppercase; letter-spacing: 1px;
        }
        .lead-row-item {
            display: grid; grid-template-columns: 1.2fr 2.5fr 2fr 1.5fr;
            padding: 14px 16px; align-items: center;
            border-bottom: 1px solid rgba(255,255,255,0.02);
            font-size: 13px; color: #fff; font-weight: 500;
        }
        .lead-row-item:last-child { border-bottom: none; }
        .lead-rank { color: var(--text-muted); font-weight: 600; }
        .lead-user { color: #e1e7ef; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .role-badge {
            background: rgba(30, 167, 255, 0.12); color: #c043ff;
            font-size: 10px; font-weight: 700; padding: 4px 10px; border-radius: 6px;
            text-transform: uppercase; text-align: center; display: inline-block; width: max-content;
        }
        .lead-keys-count { font-family: monospace; font-size: 12px; color: var(--text-muted); text-align: right; font-weight: 600; padding-right: 5px; }

        .quick-panels-section { display: flex; flex-direction: column; gap: 12px; margin-top: 5px; }
        .quick-panels-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; width: 100%; }
        .quick-card {
            background: #14121f; border: 1px solid rgba(255,255,255,0.03);
            border-radius: 20px; padding: 26px 16px; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 12px; text-align: center; cursor: pointer; transition: 0.3s;
        }
        .quick-card i { font-size: 26px; color: #1ea7ff; }
        .quick-card span { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 1px; color: #ffffff; }

        .generator-card { background: #14121f; border: 1px solid rgba(255,255,255,0.03); border-radius: 20px; padding: 25px 20px; display: flex; flex-direction: column; gap: 18px; }
        .field-label { font-size: 12px; font-weight: 700; color: #a3a3a3; text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: -10px; }
        
        .custom-select {
            background-color: #0b0a12; border: 1px solid rgba(255,255,255,0.08); color: white;
        }

        .quantity-wrapper { display: flex; background: #0b0a12; border: 1px solid rgba(255,255,255,0.08); border-radius: 12px; overflow: hidden; height: 50px; }
        .qty-btn { width: 60px; height: 100%; background: transparent; border: none; color: white; font-size: 18px; cursor: pointer; }
        .qty-input { flex: 1; height: 100%; background: transparent; border: none; text-align: center; color: white; font-size: 16px; font-weight: 700; pointer-events: none; }
        .btn-generate { background: linear-gradient(90deg, #9621ff, #f21aff); color: white; margin-top: 5px; }

        .deposit-container {
            display: flex; flex-direction: column; align-items: center; gap: 18px; padding: 10px 0;
        }
        .qr-box-wrapper {
            width: 220px; height: 220px; border: 2px dashed var(--neon-cyan);
            border-radius: 24px; display: flex; justify-content: center; align-items: center;
            background: rgba(0, 240, 255, 0.02); padding: 10px; margin-top: 10px;
        }
        .qr-box-wrapper img {
            width: 100%; height: 100%; object-fit: contain; border-radius: 14px;
        }
        .upi-display-pill {
            width: 100%; height: 50px; background: rgba(0, 240, 255, 0.05);
            border: 1px solid rgba(0, 240, 255, 0.15); border-radius: 12px;
            display: flex; justify-content: center; align-items: center; gap: 12px;
            color: var(--neon-cyan); font-weight: 600; font-size: 14px; cursor: pointer;
        }
        .warning-notice-box {
            background: rgba(255, 170, 0, 0.06); border: 1px dashed rgba(255, 170, 0, 0.25);
            border-radius: 12px; padding: 14px 16px; font-size: 12px; color: #ffbc3f;
            display: flex; gap: 12px; align-items: flex-start; line-height: 1.5;
        }
        .warning-notice-box i { font-size: 14px; margin-top: 2px; }
        .btn-submit-ref {
            background: linear-gradient(90deg, #d60093, #ff007f); color: white;
            font-weight: 700; height: 52px; margin-top: 5px; box-shadow: 0 4px 20px rgba(255, 0, 127, 0.2);
        }

        .list-container { display: flex; flex-direction: column; gap: 12px; width: 100%; }
        .empty-state { text-align: center; padding: 40px 20px; color: var(--text-muted); font-size: 13px; }
        
        .data-item-card { background: #14121f; border: 1px solid rgba(255,255,255,0.03); border-radius: 12px; padding: 15px 18px; display: flex; justify-content: space-between; align-items: center; }
        .item-details-left { display: flex; flex-direction: column; gap: 4px; flex: 1; }
        .item-title-main { font-size: 14px; font-weight: 600; color: #fff; }
        .item-sub-meta { font-size: 11px; color: var(--text-muted); }
        
        .key-row { display: flex; align-items: center; gap: 10px; margin-top: 5px; }
        .key-display-box { font-family: monospace; font-size: 13px; color: var(--neon-pink); background: rgba(0,0,0,0.2); padding: 4px 8px; border-radius: 4px; display: inline-block; }
        .inline-copy-btn { background: transparent; border: none; color: #00f0ff; cursor: pointer; font-size: 14px; padding: 4px; }

        .item-badge-right { font-size: 12px; font-weight: 700; padding: 5px 10px; border-radius: 6px; text-transform: uppercase; }
        .badge-info { background: rgba(0, 240, 255, 0.1); color: var(--neon-cyan); }

        .panel-heading { font-size: 16px; font-weight: 700; color: #ffffff; text-transform: uppercase; margin-bottom: 5px; letter-spacing: 1px; }
        .secure-badge { background: #14121f; border: 1px solid rgba(255,255,255,0.03); border-radius: 8px; padding: 10px; display: flex; justify-content: center; align-items: center; gap: 10px; font-size: 11px; font-weight: 600; color: #9ca3af; letter-spacing: 1px; text-transform: uppercase; }
        .footer-text { text-align: center; font-size: 10px; color: #4b5563; font-weight: 500; text-transform: uppercase; letter-spacing: 1px; margin-top: 10px; }

        /* --- SUB SELLER MANAGEMENT NEW UI --- */
        .subseller-grid-row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; width: 100%; }
        .subseller-manage-box { background: #14121f; border-left: 4px solid var(--success); border-radius: 16px; padding: 20px; display: flex; flex-direction: column; gap: 15px; }
        .subseller-header { display: flex; justify-content: space-between; align-items: center; font-size: 14px; font-weight: 700; color: #fff; }
        .subseller-header span { color: var(--text-muted); font-size: 11px; }
        .btn-sub-create { background: linear-gradient(135deg, #a81bfd, #f21aff); color: white; font-weight: 700; height: 48px; border-radius: 12px; box-shadow: 0 4px 15px rgba(168,27,253,0.3); }
        
        .subseller-list-wrapper { display: flex; flex-direction: column; gap: 15px; width: 100%; margin-top: 5px; }
        .subseller-card-item { background: linear-gradient(145deg, #161424, #0f0e1a); border: 1px solid rgba(255,255,255,0.03); border-radius: 18px; padding: 20px; display: flex; flex-direction: column; gap: 14px; }
        .sub-user-identity { display: flex; align-items: center; gap: 12px; }
        .sub-avatar-icon { width: 40px; height: 40px; background: rgba(30, 167, 255, 0.1); border-radius: 10px; display: flex; justify-content: center; align-items: center; color: var(--neon-purple); font-size: 16px; }
        .sub-meta-naming { display: flex; flex-direction: column; }
        .sub-name-head { font-size: 15px; font-weight: 700; color: white; }
        .sub-stats-metrics { display: flex; align-items: center; gap: 15px; font-size: 12px; color: var(--text-muted); margin-top: 2px; }
        .sub-stats-metrics span i { margin-right: 4px; }
        .metric-bal { color: #20e77d; font-weight: 600; }
        .metric-keys { color: #00f0ff; }
        
        .sub-actions-toolbar { display: flex; gap: 10px; width: 100%; }
        .sub-action-btn { flex: 1; height: 40px; border-radius: 10px; border: none; display: flex; justify-content: center; align-items: center; font-size: 14px; cursor: pointer; transition: 0.2s; color: white; }
        .btn-act-wallet { background: #00c851; }
        .btn-act-lock { background: #ffbb33; }
        .btn-act-lock.banned { background: #9e9e9e; }
        .btn-act-sync { background: #33b5e5; }
        .btn-act-trash { background: #ff4444; }
        .sub-action-btn:active { transform: scale(0.95); opacity: 0.8; }

        /* ===== AUTO PAYMENT (Add Balance) ===== */
        .ap-card { width:100%; background:linear-gradient(180deg,#1c1932,#14121f); border:1px solid rgba(255,255,255,0.07); border-radius:22px; padding:22px 16px; box-shadow:0 12px 40px rgba(0,0,0,0.5); }
        .ap-title { display:flex; align-items:center; justify-content:center; gap:10px; font-size:19px; font-weight:700; color:#fff; }
        .ap-title i { color:#ff00e5; filter:drop-shadow(0 0 8px rgba(255,0,229,.6)); }
        .ap-sub { text-align:center; color:#8a8f9e; font-size:12px; margin:6px 0 16px; }
        .ap-balance { background:linear-gradient(135deg,#ff00e5,#a1009a); border-radius:16px; padding:16px 10px; text-align:center; box-shadow:0 10px 32px rgba(255,0,229,.32); margin-bottom:20px; }
        .ap-balance small { display:block; font-size:11px; letter-spacing:1.4px; color:rgba(255,255,255,.85); font-weight:500; }
        .ap-balance b { display:block; font-size:30px; font-weight:800; color:#fff; margin-top:2px; }
        .ap-label { display:flex; align-items:center; gap:8px; color:#a7a3c2; font-size:13px; font-weight:500; margin:0 0 8px 2px; }
        .ap-input { width:100%; height:54px; background:#0a0912; border:1px solid rgba(255,255,255,.08); border-radius:14px; color:#fff; font-size:17px; font-weight:600; padding:0 16px; outline:none; transition:.25s; }
        .ap-input:focus { border-color:#ff00e5; box-shadow:0 0 0 3px rgba(255,0,229,.15); }
        .ap-input::placeholder { color:#5f5a75; font-weight:400; }
        .ap-chips { display:grid; grid-template-columns:repeat(4,1fr); gap:8px; margin:12px 0 18px; }
        .ap-chip { height:44px; background:#0a0912; border:1px solid rgba(255,255,255,.08); border-radius:12px; color:#fff; font-size:14px; font-weight:600; cursor:pointer; transition:.2s; }
        .ap-chip:active, .ap-chip.on { border-color:#ff00e5; background:rgba(255,0,229,.12); }
        .ap-method { display:flex; align-items:center; gap:12px; background:#0f1d1c; border:1.5px solid #20c77d; border-radius:14px; padding:13px 14px; margin-bottom:18px; }
        .ap-method .tick { width:32px; height:32px; border-radius:50%; background:#20c77d; color:#fff; display:flex; align-items:center; justify-content:center; font-size:14px; flex-shrink:0; }
        .ap-method b { flex:1; font-size:15px; color:#fff; }
        .ap-method span { font-size:12px; color:#8a8f9e; }
        .ap-btn { width:100%; height:54px; border:none; border-radius:16px; background:linear-gradient(90deg,#ff00e5,#c500c0); color:#fff; font-size:16px; font-weight:700; display:flex; align-items:center; justify-content:center; gap:10px; cursor:pointer; box-shadow:0 8px 28px rgba(255,0,229,.35); transition:.2s; }
        .ap-btn:active { transform:scale(.98); }
        .ap-btn:disabled { opacity:.6; cursor:not-allowed; }
        .ap-limit { display:flex; align-items:center; gap:10px; background:#0a0912; border-radius:12px; padding:12px 14px; margin-top:14px; font-size:12.5px; color:#a7a3c2; }
        .ap-limit i { color:#ff00e5; }
        .ap-overlay { position:fixed; inset:0; z-index:10010; background:rgba(5,4,10,.82); backdrop-filter:blur(10px); -webkit-backdrop-filter:blur(10px); display:flex; align-items:center; justify-content:center; padding:20px; }
        .ap-modal { width:100%; max-width:360px; background:linear-gradient(180deg,#1c1932,#14121f); border:1px solid rgba(255,255,255,.08); border-radius:24px; padding:30px 22px 24px; text-align:center; box-shadow:0 20px 60px rgba(0,0,0,.6); animation:apPop .35s ease; }
        @keyframes apPop { from{transform:scale(.9);opacity:0} to{transform:scale(1);opacity:1} }
        .ap-ico { width:78px; height:78px; border-radius:50%; margin:0 auto 16px; display:flex; align-items:center; justify-content:center; font-size:34px; color:#fff; }
        .ap-ico.ok { background:linear-gradient(135deg,#20c77d,#0e9f5f); box-shadow:0 0 40px rgba(32,199,125,.45); animation:apPulse 1.6s infinite; }
        .ap-ico.bad { background:linear-gradient(135deg,#ff2a5f,#b3123a); box-shadow:0 0 40px rgba(255,42,95,.4); }
        .ap-ico.wait { background:linear-gradient(135deg,#ff00e5,#a1009a); box-shadow:0 0 40px rgba(255,0,229,.4); }
        @keyframes apPulse { 0%,100%{box-shadow:0 0 30px rgba(32,199,125,.35)} 50%{box-shadow:0 0 55px rgba(32,199,125,.65)} }
        .ap-spin { width:46px; height:46px; border:4px solid rgba(255,255,255,.12); border-top-color:#fff; border-radius:50%; animation:apSpin .8s linear infinite; }
        @keyframes apSpin { to{transform:rotate(360deg)} }
        .ap-modal h3 { font-size:21px; font-weight:700; color:#fff; margin-bottom:6px; }
        .ap-modal p { font-size:13px; color:#8a8f9e; line-height:1.5; }
        .ap-rows { background:#0a0912; border-radius:14px; padding:6px 14px; margin:18px 0 18px; text-align:left; }
        .ap-rows div { display:flex; justify-content:space-between; gap:10px; padding:10px 0; border-bottom:1px solid rgba(255,255,255,.05); font-size:13px; color:#8a8f9e; }
        .ap-rows div:last-child { border-bottom:none; }
        .ap-rows b { color:#fff; font-weight:600; word-break:break-all; text-align:right; }
        .ap-rows b.g { color:#20e77d; }
        .ap-timer { font-size:26px; font-weight:800; color:#ff2a5f; margin:12px 0 4px; letter-spacing:1px; }
        .ap-btn2 { width:100%; height:46px; margin-top:10px; border-radius:14px; border:1px solid rgba(255,255,255,.12); background:transparent; color:#cfcbe6; font-size:14px; font-weight:600; cursor:pointer; }

        .ap-modal.wide { max-width:400px; padding:16px 14px; }
        .ap-paytop { display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; color:#fff; font-size:20px; }
        .ap-paytop span { font-size:11px; color:#8a8f9e; }
        .ap-overlay { overflow-y:auto; -webkit-overflow-scrolling:touch; }
        .ap-modal.wide { max-width:420px; padding:0; background:transparent; border:none; box-shadow:none; }
        .ap-paywrap { display:flex; flex-direction:column; gap:12px; }
        .ap-frame { width:100%; height:min(calc(100dvh - 130px),720px); min-height:560px; border:none; border-radius:28px; background:linear-gradient(180deg,#c3d5ee,#b4c9e8); box-shadow:0 24px 70px rgba(0,0,0,.55),0 0 0 1px rgba(255,255,255,.18); display:block; }
        .ap-frame-load { position:relative; }
        .ap-frame-load::before { content:''; position:absolute; left:50%; top:45%; width:42px; height:42px; margin:-21px 0 0 -21px; border:4px solid rgba(26,35,126,.15); border-top-color:#1a237e; border-radius:50%; animation:apSpin .8s linear infinite; z-index:0; }
        .ap-frame-load iframe { position:relative; z-index:1; }
        .ap-bar { display:flex; gap:10px; }
        .ap-bar button { flex:1; height:44px; border-radius:14px; border:1px solid rgba(255,255,255,.14); background:rgba(20,18,31,.85); color:#e6e3f5; font-size:13px; font-weight:600; cursor:pointer; backdrop-filter:blur(8px); }
        .ap-bar button:active { transform:scale(.97); }
        .ap-status { display:flex; align-items:center; justify-content:center; gap:8px; margin:12px 0 2px; font-size:13px; color:#cfcbe6; }
        .ap-status .dot { width:9px; height:9px; border-radius:50%; background:#20c77d; animation:apPulse 1.2s infinite; }
        .ap-status b { color:#ff2a5f; font-size:15px; }

        .bk-search { position: relative; margin-bottom: 14px; }
        .bk-search i { position: absolute; left: 18px; top: 50%; transform: translateY(-50%); color: #9aa0b4; font-size: 15px; }
        .bk-search input { width: 100%; height: 52px; border-radius: 16px; border: 1px solid rgba(255,255,255,0.08); background: #14121f; color: #fff; padding: 0 16px 0 48px; font-size: 15px; outline: none; font-family: inherit; }
        .bk-search input::placeholder { color: #7c8193; }
        .bk-chips { display: flex; gap: 10px; overflow-x: auto; padding: 2px 2px 16px; scrollbar-width: none; }
        .bk-chips::-webkit-scrollbar { display: none; }
        .bk-chip { flex: 0 0 auto; height: 44px; padding: 0 20px; border-radius: 22px; border: 1px solid rgba(255,255,255,0.1); background: #14121f; color: #e8e8f0; font-weight: 700; font-size: 14px; cursor: pointer; text-transform: uppercase; font-family: inherit; }
        .bk-chip.active { background: #2b7cff; border-color: #2b7cff; color: #fff; }
        .bk-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; align-items: start; }
        .bk-card { background: #12111c; border: 1px solid rgba(255,255,255,0.08); border-radius: 16px; padding: 14px 12px 12px; display: flex; flex-direction: column; gap: 10px; min-width: 0; }
        .bk-name { font-size: 15px; font-weight: 800; color: #fff; line-height: 1.25; text-transform: uppercase; min-height: 38px; word-break: break-word; }
        .bk-tags { display: flex; flex-direction: column; align-items: flex-start; gap: 6px; }
        .bk-tag { display: inline-flex; align-items: center; gap: 6px; font-size: 11px; font-weight: 700; color: #b3adff; border: 1px solid rgba(109,92,255,0.6); background: rgba(109,92,255,0.08); border-radius: 12px; padding: 4px 10px; text-transform: uppercase; }
        .bk-tag i { font-size: 10px; }
        .bk-divider { height: 2px; background: rgba(255,255,255,0.08); position: relative; }
        .bk-divider::before { content: ""; position: absolute; left: 0; top: 0; height: 3px; width: 35%; background: #2b7cff; border-radius: 2px; }
        .bk-img { width: 100%; aspect-ratio: 16 / 10; object-fit: contain; border-radius: 10px; background: #0b0a12; display: block; }
        .bk-img-ph { display: flex; align-items: center; justify-content: center; background: linear-gradient(135deg, #1a1830, #0b0a12); color: #2b7cff; font-size: 34px; }
        .bk-meta { display: flex; justify-content: space-between; align-items: center; gap: 6px; font-size: 12px; color: #9aa0b4; }
        .bk-meta b { color: #fff; font-size: 14px; }
        .bk-buy, .bk-dl { width: 100%; height: 46px; border-radius: 12px; border: none; color: #fff; font-weight: 700; font-size: 15px; display: flex; align-items: center; justify-content: center; gap: 8px; cursor: pointer; font-family: inherit; }
        .bk-buy { background: linear-gradient(90deg, #7b5cff, #a46bff); box-shadow: 0 0 14px rgba(123,92,255,0.35); }
        .bk-dl { background: linear-gradient(90deg, #1aa6e6, #2f8cf0); box-shadow: 0 0 14px rgba(47,140,240,0.35); }
        .bk-empty { grid-column: 1 / -1; text-align: center; color: #8a8f9e; padding: 40px 10px; font-size: 14px; }
        .bk-modal-overlay { position: fixed; inset: 0; z-index: 10000; background: rgba(5,4,10,0.8); backdrop-filter: blur(8px); -webkit-backdrop-filter: blur(8px); display: flex; align-items: center; justify-content: center; padding: 20px; }
        .bk-modal-overlay.hidden { display: none !important; }
        .bk-modal { width: 100%; max-width: 380px; background: #14121f; border: 1px solid rgba(109,92,255,0.35); border-radius: 20px; padding: 20px; display: flex; flex-direction: column; gap: 14px; max-height: 90vh; overflow-y: auto; }
        .bk-modal-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
        .bk-modal-head span { font-weight: 800; color: #fff; text-transform: uppercase; font-size: 15px; }
        .bk-x { background: transparent; border: none; color: #fff; font-size: 26px; cursor: pointer; line-height: 1; }
        .bk-plans { display: flex; flex-direction: column; gap: 8px; }
        .bk-plan { display: flex; justify-content: space-between; align-items: center; width: 100%; padding: 13px 14px; border-radius: 12px; border: 1px solid rgba(255,255,255,0.1); background: #0b0a12; color: #e8e8f0; font-family: inherit; font-size: 14px; cursor: pointer; }
        .bk-plan b { color: #fff; }
        .bk-plan.active { border-color: #2b7cff; box-shadow: 0 0 10px rgba(109,92,255,0.35); }
        .bk-total { display: flex; justify-content: space-between; align-items: center; color: #9aa0b4; font-size: 14px; }
        .bk-total b { color: #fff; font-size: 20px; }
    
        /* ===== MAINTENANCE PREMIUM UI ===== */
        #maint-overlay { display:none; position:fixed; inset:0; z-index:99999; align-items:center; justify-content:center; padding:24px; background:radial-gradient(circle at 50% 25%, #2d1d66 0%, #120e24 45%, #07060d 100%); overflow:hidden; }
        #maint-overlay::before, #maint-overlay::after { content:""; position:absolute; width:420px; height:420px; border-radius:50%; filter:blur(90px); opacity:.35; pointer-events:none; }
        #maint-overlay::before { background:#7b5cff; top:-120px; left:-120px; }
        #maint-overlay::after { background:#00e5ff; bottom:-140px; right:-120px; }
        .maint-card { position:relative; z-index:1; width:100%; max-width:400px; text-align:center; padding:34px 26px 28px; border-radius:24px; background:rgba(20,18,31,.7); border:1px solid rgba(123,92,255,.35); box-shadow:0 0 40px rgba(123,92,255,.25), inset 0 0 30px rgba(255,255,255,.02); backdrop-filter:blur(14px); -webkit-backdrop-filter:blur(14px); color:#e8e8f0; font-family:inherit; }
        .maint-orbit { width:110px; height:110px; margin:0 auto 18px; position:relative; }
        .maint-orbit::before { content:""; position:absolute; inset:0; border-radius:50%; border:2px dashed rgba(0,229,255,.45); animation:maintSpin 9s linear infinite; }
        .maint-ring { position:absolute; inset:14px; border-radius:50%; display:flex; align-items:center; justify-content:center; font-size:34px; color:#fff; background:linear-gradient(135deg,#7b5cff,#00e5ff); box-shadow:0 0 30px rgba(123,92,255,.6); animation:maintPulse 2.4s ease-in-out infinite; }
        .maint-badge { display:inline-flex; align-items:center; gap:8px; font-size:10px; font-weight:700; letter-spacing:1.4px; text-transform:uppercase; color:#ffb4d1; background:rgba(255,0,127,.12); border:1px solid rgba(255,0,127,.35); padding:6px 12px; border-radius:20px; }
        .maint-dot { width:7px; height:7px; border-radius:50%; background:#ff3d8b; box-shadow:0 0 10px #ff3d8b; animation:maintBlink 1.2s infinite; }
        .maint-t { font-size:22px; font-weight:800; margin:16px 0 10px; letter-spacing:.3px; }
        .maint-m { font-size:14px; line-height:1.6; color:#9b98b0; white-space:pre-wrap; }
        .maint-bar { height:4px; margin-top:24px; border-radius:4px; background:rgba(255,255,255,.07); overflow:hidden; }
        .maint-bar span { display:block; height:100%; width:40%; border-radius:4px; background:linear-gradient(90deg,#7b5cff,#00e5ff); animation:maintSlide 1.6s ease-in-out infinite; }
        @keyframes maintSpin { to { transform:rotate(360deg); } }
        @keyframes maintPulse { 0%,100% { transform:scale(1); } 50% { transform:scale(1.07); } }
        @keyframes maintBlink { 0%,100% { opacity:1; } 50% { opacity:.2; } }
        @keyframes maintSlide { 0% { transform:translateX(-100%); } 100% { transform:translateX(260%); } }
        .bk-maint { background:linear-gradient(90deg,#3b3650,#4b4466) !important; box-shadow:none !important; cursor:not-allowed; color:#d9d4f0 !important; }
        .bk-card-maint { border-color:rgba(255,184,0,.3) !important; }
        .bk-card-maint .bk-img { filter:grayscale(.6) brightness(.8); }
        .bk-maint-tag { display:inline-flex; align-items:center; gap:6px; align-self:flex-start; font-size:10px; font-weight:700; letter-spacing:.8px; text-transform:uppercase; color:#ffcc66; background:rgba(255,184,0,.1); border:1px solid rgba(255,184,0,.35); padding:4px 10px; border-radius:20px; }

        .nav-actions{display:flex;gap:8px;align-items:center;margin-left:auto;margin-right:10px;}
        .nav-red{background:#e00000;color:#fff;border:none;border-radius:8px;padding:8px 10px;font-weight:700;font-size:12px;cursor:pointer;}
        .nav-pal{background:transparent;color:#06efe6;border:1px solid #06efe6;border-radius:8px;padding:7px 10px;cursor:pointer;}
        .float-tg{position:fixed;right:16px;bottom:18px;width:54px;height:54px;border-radius:50%;background:#1c9be6;color:#fff;border:none;font-size:22px;z-index:998;box-shadow:0 0 18px rgba(28,155,230,.7);cursor:pointer;}
        .sidebar-label{font-size:11px;letter-spacing:1.5px;color:#06efe6;margin:14px 14px 4px;opacity:.8;}
        .lnk-btn{display:flex;align-items:center;justify-content:center;gap:8px;width:100%;padding:13px;border-radius:12px;background:#0d1426;color:#e8f6ff;border:1.5px solid #06efe6;font-weight:800;letter-spacing:.5px;cursor:pointer;margin:12px 0;}
        .lnk-green{border-color:#1fcb7a;color:#1fcb7a;}
        .safe-bar{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:12px 14px;border-radius:12px;background:#0d1020;border:1px solid #1f4f8f;margin:12px 0;font-weight:700;font-size:13px;color:#e8e8f5;}
        .lang-sw button{border:1px solid #1f4f8f;background:#12142a;color:#fff;padding:5px 10px;border-radius:6px;font-weight:700;cursor:pointer;}
        .lang-sw button.on{background:#2b7cff;}
        .nb-card{margin:14px 0;padding:18px;border-radius:18px;background:#0b0d14;border:1.5px solid #2b7cff;box-shadow:0 0 16px rgba(43,124,255,.3);}
        .nb-card.g{border-color:#1fcb7a;box-shadow:0 0 16px rgba(31,203,122,.3);}
        .nb-card.y{border-color:#f5b73b;box-shadow:0 0 16px rgba(245,183,59,.25);}
        .nb-t{font-weight:800;font-size:16px;margin-bottom:8px;display:flex;gap:8px;align-items:center;}
        .nb-row{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0;}
        .nb-pill{padding:6px 12px;border-radius:8px;background:#2a1b3d;color:#bfe3ff;font-size:12px;font-weight:700;}
        .nb-pill2{padding:6px 12px;border-radius:8px;background:#3a3236;color:#fff;font-size:12px;font-weight:700;}
        .nb-bar{height:6px;background:#1a1d2b;border-radius:6px;overflow:hidden;margin:10px 0;}
        .nb-bar>div{height:100%;background:linear-gradient(90deg,#2b7cff,#4aa3ff);width:0;}
        .nb-btn{border:1.5px solid #06efe6;background:transparent;color:#06efe6;padding:10px 14px;border-radius:10px;font-weight:800;cursor:pointer;margin:4px 6px 4px 0;}
        .nb-btn.fill{background:linear-gradient(90deg,#1fcb7a,#06efe6);color:#04141a;border:none;}
        .dp-tabs{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:14px 0;}
        .dp-tabs button{padding:12px;border-radius:10px;border:1px solid #2a2d45;background:#0d1020;color:#fff;font-weight:800;font-size:12px;cursor:pointer;}
        .dp-tabs button.on{background:#2b7cff;border-color:#2b7cff;}
        .dp-tabs button.red{color:#ff5a6e;border-color:#6b1f2a;background:#1a0b10;}
        .bk-sec{color:#06efe6;font-weight:800;letter-spacing:1px;margin:16px 0 8px;text-shadow:0 0 8px rgba(6,239,230,.6);}
        .bk-balbar{display:flex;justify-content:space-between;align-items:center;padding:12px 14px;border-radius:12px;border:2px solid #2b7cff;background:#0b0d14;font-weight:800;font-size:12px;}
        .bk-balbar b{font-size:20px;}
        .bk-fbox{padding:12px;border-radius:12px;background:#0b0d14;border:1px solid #2a2d45;}
        .bk-fbox .field-label{margin:6px 0;}
        .bk-feats .bk-feat{display:flex;gap:8px;align-items:center;padding:8px 10px;margin:6px 0;border-radius:8px;background:#0e1424;border-left:3px solid #06efe6;font-size:13px;}
        .bk-feat-more{display:none !important;}
        .bk-feats.open .bk-feat-more{display:flex !important;}
        .bk-more{text-align:center;cursor:pointer;color:#cbd5e1;padding:4px;}
        .bk-act{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:10px;}
        .bk-act button{padding:10px;border-radius:8px;background:#0b0d14;color:#fff;font-weight:700;font-size:12px;cursor:pointer;border:1px solid #cbd5e1;}
        .bk-act .vid{border-color:#e0364f;}
        .bk-pk{grid-column:1/3;background:linear-gradient(90deg,#2b7cff,#4aa3ff) !important;border:none !important;padding:13px !important;font-size:14px !important;}
        .mk-tools{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0;}
        .mk-tools input{flex:1;min-width:150px;padding:10px 12px;border-radius:10px;border:1px solid #2a2d45;background:#0d1020;color:#fff;}
        .ann{overflow:hidden;white-space:nowrap;border-radius:12px;border:1px solid #1f4f8f;background:linear-gradient(90deg,#0d1020,#15183a);padding:9px 0;margin-bottom:12px;color:#ffd86b;font-weight:700;font-size:13px;}
        .ann span{display:inline-block;padding-left:100%;animation:annm 16s linear infinite;}
        @keyframes annm{to{transform:translateX(-100%);}}
        @keyframes glowp{0%,100%{filter:drop-shadow(0 0 4px rgba(25,181,255,.35));}50%{filter:drop-shadow(0 0 12px rgba(25,181,255,.7));}}
        .main-balance-box{animation:glowp 3.5s ease-in-out infinite;}
        .nb-card,.bk-card,.quick-card,.lnk-btn,.nb-btn{transition:transform .18s ease,box-shadow .18s ease;}
        .nb-card:hover,.bk-card:hover,.quick-card:hover{transform:translateY(-3px);}
        .lnk-btn:active,.nb-btn:active,.bk-act button:active,.nav-red:active{transform:scale(.96);}
        .quick-panels-grid{grid-template-columns:repeat(3,1fr) !important;gap:12px !important;}
        .quick-card{background:#0b0a14 !important;border:1.5px solid var(--c,#1ea7ff) !important;box-shadow:0 0 14px var(--cg,rgba(30,167,255,.3)),inset 0 0 12px var(--cg,rgba(30,167,255,.12));padding:22px 6px !important;border-radius:18px !important;gap:10px !important;}
        .quick-card i{color:var(--c,#1ea7ff) !important;font-size:30px !important;filter:drop-shadow(0 0 6px var(--c));}
        .quick-card span{font-size:11px !important;letter-spacing:.8px !important;}
        .nav-avatar{width:46px;height:46px;border-radius:50%;object-fit:cover;border:2px solid #1ea7ff;box-shadow:0 0 12px rgba(30,167,255,.85);cursor:pointer;flex-shrink:0;background:#000;}
        .nav-actions{margin-right:10px;}
        .bk-grid{display:grid !important;grid-template-columns:1fr !important;gap:16px !important;}
        .bk-card{background:#09090e !important;border:2px solid #6f7bff !important;border-radius:18px !important;box-shadow:0 0 18px rgba(111,123,255,.5);padding:0 0 12px !important;overflow:hidden;}
        .bk-card>*:not(.bk-media){margin-left:12px;margin-right:12px;}
        .bk-media{position:relative;overflow:hidden;margin:0 !important;}
        .bk-media .bk-img{width:100%;aspect-ratio:16/9 !important;object-fit:cover !important;border-radius:0 !important;display:block;}
        .bk-media .bk-img-ph{height:96px !important;aspect-ratio:auto !important;font-size:28px !important;background:#101022 !important;color:#6f7bff !important;display:flex;align-items:center;justify-content:center;}
        .bk-badges{position:absolute;top:8px;left:8px;display:flex;gap:5px;flex-wrap:wrap;z-index:2;}
        .bk-badge{background:rgba(70,70,82,.82);color:#fff;font-weight:800;font-size:10px;padding:4px 8px;border-radius:6px;text-transform:uppercase;letter-spacing:.3px;}
        .bk-badge.g{background:rgba(43,124,255,.85);}
        .bk-play{position:absolute;left:50%;top:50%;transform:translate(-50%,-50%);width:46px;height:46px;border-radius:50%;background:rgba(0,0,0,.4);border:3px solid #06efe6;color:#fff;font-size:16px;box-shadow:0 0 14px rgba(6,239,230,.6);cursor:pointer;z-index:2;}
        .bk-card .bk-name{text-align:center;margin-top:10px !important;margin-bottom:8px !important;font-size:14px !important;font-weight:800;letter-spacing:.4px;color:#fff;text-shadow:0 0 8px rgba(111,123,255,.8);}
        .bk-feats .bk-feat{display:flex;gap:8px;align-items:center;padding:9px 11px;margin:6px 0;border-radius:8px;background:#0d1320;border-left:2px solid #06efe6;font-size:11px;font-weight:700;color:#e8ecf5;text-transform:uppercase;letter-spacing:.3px;}
        .bk-feats .bk-feat i{color:#06efe6 !important;font-size:12px;}
        .bk-feat-more{display:none !important;}
        .bk-feats.open .bk-feat-more{display:flex !important;}
        .bk-more{text-align:center;cursor:pointer;color:#e0e4f5;font-size:13px;padding:2px 0;}
        .bk-act{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:8px;}
        .bk-act button{display:flex;align-items:center;justify-content:center;gap:6px;padding:9px 4px;border-radius:5px;background:#000;color:#fff;font-weight:800;font-size:10.5px;letter-spacing:.2px;text-transform:uppercase;border:1px solid #06efe6;cursor:pointer;line-height:1.2;text-align:center;}
        .bk-act .vid{border-color:#ff3b3b;}
        .bk-act .bk-pk{grid-column:1/3;background:linear-gradient(90deg,#6f7bff,#8b5fd0);border:none;border-radius:9px;color:#fff;font-size:12px;padding:11px;letter-spacing:1px;box-shadow:none;}
        .bk-prow{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:9px 12px;margin-top:8px;border-radius:9px;background:#101016;border:1px solid rgba(255,255,255,.07);}
        .bk-prow .pn{font-weight:600;font-size:11px;color:#c7c9d6;}.bk-prow .pp{font-weight:800;font-size:15px;color:#fff;margin-top:1px;}
        .bk-sold{background:#25252f;color:#9a9ab0;font-weight:800;font-size:10px;padding:7px 11px;border-radius:7px;}
        .bk-q{width:40px;text-align:center;background:#1d1d26;color:#fff;border:1px solid #2c2c38;border-radius:7px;padding:7px 0;margin-right:6px;font-weight:700;font-size:12px;}
        .bk-bybtn{background:linear-gradient(90deg,#a24be8,#e44fc0);color:#fff;border:none;font-weight:800;font-size:11px;padding:8px 13px;border-radius:6px;cursor:pointer;letter-spacing:.5px;}
        .lm-logo{width:170px;height:170px;border-radius:50%;object-fit:cover;display:block;margin:0 auto 10px;border:3px solid #1ea7ff;box-shadow:0 0 26px rgba(30,167,255,.9),0 0 56px rgba(30,167,255,.45);animation:lmfloat 4s ease-in-out infinite;}
        @keyframes lmfloat{0%,100%{transform:translateY(0);}50%{transform:translateY(-6px);}}
        .wc-card{display:flex;align-items:center;gap:11px;padding:12px;margin-bottom:12px;border-radius:18px;background:linear-gradient(135deg,#0a1630,#0b0a12);border:1.5px solid #1ea7ff;box-shadow:0 0 16px rgba(30,167,255,.4),inset 0 0 14px rgba(30,167,255,.1);}
        .wc-av{width:46px;height:46px;border-radius:50%;object-fit:cover;border:2px solid #1ea7ff;box-shadow:0 0 10px rgba(30,167,255,.8);background:#000;}
        .wc-txt{flex:1;min-width:0;}.wc-hi{font-size:11px;color:#8fb8e8;}.wc-name{font-weight:800;font-size:16px;letter-spacing:1px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
        .wc-role{padding:6px 11px;border-radius:999px;background:#12305c;color:#7cc4ff;font-weight:800;font-size:10px;letter-spacing:1px;}
        .wc-role.gold{background:linear-gradient(90deg,#f5b73b,#ff9d2f);color:#1b1100;box-shadow:0 0 10px rgba(245,183,59,.6);}
        .bk-ribbon{position:absolute;top:10px;right:10px;z-index:3;font-weight:900;font-size:10px;letter-spacing:.7px;padding:5px 10px;border-radius:999px;color:#fff;text-transform:uppercase;box-shadow:0 0 12px rgba(0,0,0,.5);}
        .bk-rb-new{background:linear-gradient(90deg,#16c172,#06efe6);color:#02140f;}
        .bk-rb-hot{background:linear-gradient(90deg,#ff3d3d,#ff8a1f);animation:hotp 1.4s ease-in-out infinite;}
        .bk-rb-best{background:linear-gradient(90deg,#f5b73b,#ffd86b);color:#2a1a00;}
        @keyframes hotp{0%,100%{box-shadow:0 0 8px rgba(255,90,30,.5);}50%{box-shadow:0 0 18px rgba(255,90,30,.95);}}
</style>
<style id="cyan-auth-theme">
#auth-screen{background:#000!important;}
#auth-canvas{position:absolute;inset:0;width:100%;height:100%;z-index:0;}
#auth-screen .lm-card{width:min(92vw,400px);padding:36px 26px 24px;border-radius:30px;border:1px solid rgba(0,229,255,.12);
  border-right:2px solid #00e5ff;border-bottom:2px solid #00e5ff;
  background:linear-gradient(180deg,#0b1118,#080d13);
  box-shadow:0 0 70px rgba(0,229,255,.12),inset 0 0 30px rgba(0,229,255,.03);}
#auth-screen .lm-card::after{left:auto;right:auto;left:0;width:55%;bottom:-2px;height:2px;border-radius:0;
  background:#00e5ff;box-shadow:0 0 10px rgba(0,229,255,.8);}
.cy-ring{width:84px;height:84px;margin:0 auto 14px;border-radius:50%;border:2px dashed #1aa7b8;display:flex;align-items:center;justify-content:center;
  box-shadow:0 0 18px rgba(0,229,255,.25);font-size:34px;color:#9fd8e6;animation:svSpin 24s linear infinite;}
.cy-ring i{animation:svSpin 24s linear infinite reverse;}
.cy-brand{font-size:32px;font-weight:800;letter-spacing:3px;color:#fff;text-shadow:0 0 14px rgba(0,229,255,.8);line-height:1.1;}
.cy-brand span{color:#00e5ff;}
.cy-sub{font-size:11px;letter-spacing:5px;color:#d6e4ea;margin:6px 0 24px;text-transform:uppercase;font-weight:600;}
#auth-screen .lm-field{margin-bottom:14px;}
#auth-screen .lm-field input{height:50px;padding:0 16px;border-radius:14px;background:#02060a;border:1px solid #1d2a33;box-shadow:none;font-size:14px;letter-spacing:.5px;}
#auth-screen .lm-field input::placeholder{color:#7d8a93;letter-spacing:1px;font-size:13px;}
#auth-screen .lm-field input:focus{border-color:#00e5ff;box-shadow:0 0 0 3px rgba(0,229,255,.12);}
#auth-screen .lm-btn{height:54px;border-radius:14px;margin-top:6px;color:#00131a;font-size:15px;letter-spacing:1px;
  background:linear-gradient(90deg,#00c8ff,#00f0ff);box-shadow:0 8px 24px rgba(0,229,255,.28);text-shadow:none;}
.cy-or{position:relative;margin:16px 0 14px;text-align:center;font-size:12px;letter-spacing:2px;color:#6f7b84;font-weight:700;}
.cy-or::before{content:'';position:absolute;left:0;right:0;top:50%;border-top:1px dashed #1d2a33;}
.cy-or span{position:relative;background:#080d13;padding:0 10px;}
.cy-ghost{width:100%;height:50px;margin-bottom:10px;border-radius:14px;cursor:pointer;font-weight:700;font-size:13px;letter-spacing:1.5px;
  background:rgba(0,229,255,.06);border:1px solid #00b8d4;color:#00e5ff;text-shadow:0 0 8px rgba(0,229,255,.5);font-family:'Poppins',sans-serif;}
.cy-ghost i{font-size:10px;margin-right:8px;}
.cy-ghost.green{background:rgba(0,255,80,.05);border:2px solid #19e63c;color:#2dff4f;text-shadow:0 0 8px rgba(0,255,80,.5);box-shadow:0 0 12px rgba(0,255,80,.25);}
#auth-screen .lm-toggle{margin-top:14px;font-size:13px;color:#aab6bd;}
#auth-screen .lm-toggle span{color:#00b8ff;text-shadow:none;}
#auth-screen .lm-foot{color:#3b6f7a;margin-top:18px;}
.cy-ref{margin:-8px 0 16px;padding:10px 12px;border-radius:12px;font-size:12.5px;color:#d9faff;background:rgba(0,229,255,.08);border:1px solid rgba(0,229,255,.35);}
.cy-ref b{color:#00e5ff;}
</style>
<style id="aryan-plus-css">
/* ===== ARYAN PLUS: RAINBOW COLOURFUL THEME (additive - original styles untouched) ===== */
@property --rb-a{syntax:'<angle>';inherits:false;initial-value:0deg}
:root{--rb:linear-gradient(90deg,#ff2a2a,#ff9a00,#ffe600,#2bff5a,#00e5ff,#3d6bff,#b516ff,#ff2fb3,#ff2a2a);--rb-conic:conic-gradient(from var(--rb-a),#ff2a2a,#ff9a00,#ffe600,#2bff5a,#00e5ff,#3d6bff,#b516ff,#ff2fb3,#ff2a2a)}
@keyframes rbSpin{to{--rb-a:360deg}}@keyframes rbSlide{to{background-position:300% 0}}@keyframes rbGlow{0%,100%{filter:drop-shadow(0 0 6px rgba(255,255,255,.15))}50%{filter:drop-shadow(0 0 14px rgba(255,255,255,.35))}}
/* animated rainbow strip on top of the page */
body::before{content:"";position:fixed;left:0;right:0;top:0;height:3px;z-index:99999;background:var(--rb);background-size:300% 100%;animation:rbSlide 6s linear infinite;pointer-events:none}
/* rainbow headings / brand text */
.sidebar-header-title,.wc-name,.glass h2,.bk-name,.px-title,.main-balance-val,.stat-huge-num{background:var(--rb);background-size:300% 100%;-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;color:transparent;animation:rbSlide 8s linear infinite}
/* rainbow animated borders on cards */
.glass,.bk-card,.stat-mini-card,.stat-wide-card,.main-balance-box,.nb-card,.px-card,.sidebar-user-card{position:relative;border-color:transparent!important}
.glass::after,.bk-card::after,.stat-mini-card::after,.stat-wide-card::after,.main-balance-box::after,.nb-card::after,.px-card::after,.sidebar-user-card::after{content:"";position:absolute;inset:0;border-radius:inherit;padding:1.5px;background:var(--rb-conic);animation:rbSpin 7s linear infinite;-webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask-composite:exclude;pointer-events:none;opacity:.85}
/* rainbow buttons */
.btn-generate,.lm-btn,.bk-buy,.bk-pk,.btn-cyan,.px-btn,#bk-confirm,.btn-purple{background:var(--rb)!important;background-size:300% 100%!important;animation:rbSlide 5s linear infinite;color:#fff!important;text-shadow:0 1px 3px rgba(0,0,0,.55);border:none!important;font-weight:800}
.sidebar-item.active-menu{background:linear-gradient(90deg,rgba(255,42,42,.22),rgba(255,230,0,.18),rgba(43,255,90,.18),rgba(0,229,255,.2),rgba(181,22,255,.22))!important;box-shadow:inset 3px 0 0 #ff2fb3}
.sidebar-item i{background:var(--rb);background-size:300% 100%;-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;animation:rbSlide 7s linear infinite}
.navbar{border-bottom:2px solid transparent!important;border-image:var(--rb) 1;border-image-slice:1}
input:focus,textarea:focus,select:focus{outline:none;box-shadow:0 0 0 2px rgba(255,255,255,.08),0 0 14px rgba(0,229,255,.55),0 0 22px rgba(255,47,179,.35)!important}
.px-rbtxt{background:var(--rb);background-size:300% 100%;-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;animation:rbSlide 8s linear infinite;font-weight:800}
@media(prefers-reduced-motion:reduce){*{animation:none!important}}

/* ===== SHINE / GLOSS (v2) ===== */
@keyframes rb-shine{0%{transform:translateX(-140%) skewX(-20deg)}55%,100%{transform:translateX(260%) skewX(-20deg)}}
@keyframes rb-glow{0%,100%{box-shadow:0 0 14px rgba(255,0,128,.35),0 0 28px rgba(0,229,255,.18)}50%{box-shadow:0 0 22px rgba(0,255,128,.4),0 0 40px rgba(255,200,0,.22)}}
@keyframes rb-spark{0%,100%{filter:drop-shadow(0 0 6px #ff00aa) brightness(1)}33%{filter:drop-shadow(0 0 10px #00e5ff) brightness(1.25)}66%{filter:drop-shadow(0 0 10px #ffe600) brightness(1.15)}}
.btn-generate,.lm-btn,.bk-buy,.bk-pk,.btn-cyan,.px-btn,#bk-confirm,.btn-purple,.ax-btn,.cy-ghost{position:relative;overflow:hidden;isolation:isolate}
.btn-generate::before,.lm-btn::before,.bk-buy::before,.btn-cyan::before,.px-btn::before,#bk-confirm::before,.btn-purple::before,.ax-btn::before,.cy-ghost::before{content:"";position:absolute;top:0;left:0;width:40%;height:100%;background:linear-gradient(100deg,transparent,rgba(255,255,255,.55),transparent);transform:translateX(-140%) skewX(-20deg);animation:rb-shine 3.6s ease-in-out infinite;pointer-events:none;z-index:1}
.lm-btn,.btn-cyan,.px-btn,.ax-btn{animation:rb-glow 4s ease-in-out infinite}
.cy-ring i,.cy-brand,.sidebar-header-title,.sidebar-logo-icon-bg{animation:rb-spark 5s linear infinite}
.glass,.px-card,.ax-card,.lm-card,.bk-card,.stat-card{background-image:linear-gradient(135deg,rgba(255,255,255,.07) 0%,rgba(255,255,255,0) 38%),linear-gradient(315deg,rgba(255,255,255,.04),transparent 30%)}
.px-google{background:#fff!important;color:#222!important;border:2px solid transparent!important;text-shadow:none!important;box-shadow:0 0 14px rgba(255,255,255,.35)!important}
@media (prefers-reduced-motion:reduce){.btn-generate::before,.lm-btn::before,.bk-buy::before,.btn-cyan::before,.px-btn::before,#bk-confirm::before,.btn-purple::before,.ax-btn::before,.cy-ghost::before,.cy-ring i,.cy-brand,.lm-btn,.btn-cyan,.px-btn,.ax-btn{animation:none!important}}
/* ===== ARYAN PLUS (user) components ===== */
.px-wrap{padding:6px 0 30px}.px-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:6px 0 14px}.px-title{font-size:22px;font-weight:800;margin:0}
.px-card{background:rgba(18,18,30,.78);border-radius:18px;padding:16px;margin-bottom:14px;backdrop-filter:blur(12px)}
.px-muted{color:#9aa0b5;font-size:13px}.px-row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.px-sp{flex:1}
.px-in,.px-sel{background:rgba(0,0,0,.45);border:1px solid rgba(255,255,255,.14);border-radius:12px;color:#fff;padding:11px 13px;font:inherit;min-height:42px;min-width:0}
.px-in.grow{flex:1;min-width:180px}.px-sel option{background:#14121f;color:#fff}
.px-btn{border:none;cursor:pointer;border-radius:12px;padding:10px 16px;font:inherit;font-size:13px;min-height:40px;display:inline-flex;align-items:center;gap:8px;justify-content:center}
.px-btn.ghost{background:rgba(255,255,255,.08)!important;animation:none!important;border:1px solid rgba(255,255,255,.18)!important}
.px-btn.red{background:linear-gradient(135deg,#ff2d3f,#c20f20)!important;animation:none!important}
.px-btn:disabled{opacity:.5;cursor:not-allowed}
.px-pid{display:inline-flex;align-items:center;justify-content:center;min-width:46px;padding:4px 10px;border-radius:9px;background:rgba(124,92,255,.16);border:1px solid rgba(124,92,255,.7);color:#d6c9ff;font-weight:800;font-family:monospace;font-size:13px}
.px-badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:800;letter-spacing:.04em;border:1px solid rgba(255,255,255,.2);color:#cfd3e3}
.px-badge.ok{color:#2bff8a;border-color:#2bff8a66;background:#2bff8a14}.px-badge.warn{color:#ffb020;border-color:#ffb02066;background:#ffb02014}.px-badge.err{color:#ff4d6a;border-color:#ff4d6a66;background:#ff4d6a14}.px-badge.info{color:#00e5ff;border-color:#00e5ff66;background:#00e5ff14}
/* product list - desktop table style, mobile compact cards (no field removed) */
.px-ph,.px-pr{display:grid;grid-template-columns:minmax(170px,1.5fr) 80px minmax(260px,2.4fr) 120px 120px minmax(150px,1.2fr);gap:14px;align-items:center}
.px-ph{padding:0 14px 8px;font-size:11px;letter-spacing:.1em;text-transform:uppercase;font-weight:800;color:#00e5ff}
.px-pr{padding:13px 14px;margin-bottom:10px;border-radius:16px;background:rgba(18,18,30,.8);position:relative}
.px-pr .cl{display:none;font-size:10px;letter-spacing:.1em;color:#00e5ff;font-weight:800;text-transform:uppercase;margin-bottom:3px}
.px-nm{font-weight:800;font-size:15px;display:flex;align-items:center;gap:10px;min-width:0}.px-th{width:42px;height:42px;border-radius:10px;object-fit:cover;background:rgba(255,255,255,.07);flex:none;display:flex;align-items:center;justify-content:center;overflow:hidden}.px-th img{width:100%;height:100%;object-fit:cover}
.px-plans{display:flex;flex-wrap:wrap;gap:8px}
.px-chip{display:inline-flex;flex-direction:column;gap:2px;padding:8px 12px;border-radius:12px;background:rgba(0,0,0,.4);border:1px solid rgba(255,255,255,.18);color:#fff;cursor:pointer;font:inherit;font-size:12px;text-align:left;line-height:1.35;transition:.18s}
.px-chip:hover{transform:translateY(-2px);border-color:#00e5ff;box-shadow:0 6px 18px rgba(0,229,255,.25)}.px-chip b{font-size:13px}.px-chip .tg{color:#00e5ff;font-weight:800;font-size:11px}.px-chip .pr{color:#2bff8a;font-weight:800}.px-chip.off{opacity:.45;cursor:not-allowed;transform:none;box-shadow:none}
.px-desc{font-size:12px;color:#aeb4c7;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.px-ov{position:fixed;inset:0;background:rgba(2,3,10,.78);backdrop-filter:blur(6px);z-index:100001;display:flex;align-items:center;justify-content:center;padding:14px}
.px-md{width:100%;max-width:560px;max-height:92vh;overflow:auto;background:#10101c;border:1px solid rgba(255,255,255,.16);border-radius:20px;padding:0}
.px-md-h{display:flex;align-items:center;gap:10px;padding:14px 18px;border-bottom:1px solid rgba(255,255,255,.1);position:sticky;top:0;background:#10101c;z-index:2}.px-md-h b{flex:1;font-size:16px}.px-md-b{padding:18px}
.px-kv{display:grid;grid-template-columns:120px 1fr;gap:10px;padding:9px 0;border-bottom:1px solid rgba(255,255,255,.07);font-size:13px}.px-kv>b{color:#00e5ff;font-size:11px;letter-spacing:.1em;text-transform:uppercase;padding-top:2px}
.px-media{aspect-ratio:16/9;border-radius:14px;overflow:hidden;background:#000;margin-bottom:12px}.px-media img,.px-media video,.px-media iframe{width:100%;height:100%;object-fit:cover;border:0}
.px-code{font-family:monospace;font-size:12.5px;background:#05060c;border:1px solid rgba(255,255,255,.1);border-radius:14px;padding:14px;overflow:auto;white-space:pre;line-height:1.7;color:#cfe3ff}
.px-key{display:flex;gap:8px;align-items:center;background:#05060c;border:1px solid rgba(255,255,255,.12);border-radius:12px;padding:11px 13px;font-family:monospace;word-break:break-all;margin:10px 0}
.px-ann{display:flex;gap:10px;padding:12px 14px;border-radius:14px;margin-bottom:10px;background:rgba(0,229,255,.07);border:1px solid rgba(0,229,255,.3)}.px-ann.warning{background:rgba(255,176,32,.08);border-color:rgba(255,176,32,.4)}.px-ann.success{background:rgba(43,255,138,.07);border-color:rgba(43,255,138,.35)}
.px-slider{position:relative;border-radius:18px;overflow:hidden;margin-bottom:14px;aspect-ratio:16/5;background:#000}.px-slider img{position:absolute;inset:0;width:100%;height:100%;object-fit:cover;opacity:0;transition:opacity .8s}.px-slider img.on{opacity:1}
.px-plan{display:grid;grid-template-columns:1fr 1fr;gap:14px}
@media(min-width:0px){.px-ph{display:none}.px-pr{grid-template-columns:auto 1fr 1fr;gap:10px 12px}.px-pr>.c-n,.px-pr>.c-p,.px-pr>.c-d{grid-column:1/-1}.px-pr .cl{display:block}.px-plan{grid-template-columns:1fr}}
@media(max-width:520px){.px-kv{grid-template-columns:1fr;gap:2px}.px-title{font-size:19px}}
@media(min-width:0px){.px-pr>.c-n{order:1}.px-pr>.c-pid{order:2}.px-pr>.c-st{order:3}.px-pr>.c-cat{order:4}.px-pr>.c-p{order:5}.px-pr>.c-d{order:6}.px-pr{grid-template-columns:auto auto 1fr}.px-pr>.c-cat{justify-self:end}}
.sidebar-logo-icon-bg img{width:100%;height:100%;object-fit:cover;border-radius:inherit;display:block}
.cy-ring img{width:70px;height:70px;border-radius:50%;object-fit:cover;display:block}
.sidebar-item{padding:8px 12px!important;gap:10px!important;font-size:12.5px!important}
.sidebar-label{margin:8px 12px 2px!important}
.ap-methods{display:flex;flex-direction:column;gap:8px;margin-bottom:14px}
.ap-methods .ap-method{margin-bottom:0;cursor:pointer;opacity:.55}
.ap-methods .ap-method.sel{opacity:1}
.ap-methods .ap-method:not(.sel) .tick{background:#2a3342}
.ap-methods .ap-method:not(.sel){border-color:#2a3342}
html[data-theme="ocean"]{--bg-color:#06121f;--sidebar-bg:#081a2c;--input-bg:#0e2237;--card-bg:#081a2ccc;--card-border:#22d3ee33;--neon-cyan:#22d3ee;--neon-purple:#3b82f6;--neon-pink:#0ea5e9;--rb:linear-gradient(90deg,#22d3ee,#3b82f6,#06b6d4,#60a5fa,#22d3ee);--rb-conic:conic-gradient(from var(--rb-a),#22d3ee,#3b82f6,#06b6d4,#60a5fa,#22d3ee)}
html[data-theme="emerald"]{--bg-color:#06140e;--sidebar-bg:#08201a;--input-bg:#0d2a21;--card-bg:#08201acc;--card-border:#34d39933;--neon-cyan:#34d399;--neon-purple:#10b981;--neon-pink:#84cc16;--rb:linear-gradient(90deg,#34d399,#10b981,#a3e635,#14b8a6,#34d399);--rb-conic:conic-gradient(from var(--rb-a),#34d399,#10b981,#a3e635,#14b8a6,#34d399)}
html[data-theme="sunset"]{--bg-color:#160a08;--sidebar-bg:#1f0f0b;--input-bg:#2a1511;--card-bg:#1f0f0bcc;--card-border:#fb923c33;--neon-cyan:#fb923c;--neon-purple:#f43f5e;--neon-pink:#fbbf24;--rb:linear-gradient(90deg,#f43f5e,#fb923c,#fbbf24,#ec4899,#f43f5e);--rb-conic:conic-gradient(from var(--rb-a),#f43f5e,#fb923c,#fbbf24,#ec4899,#f43f5e)}
html[data-theme="royal"]{--bg-color:#0d0820;--sidebar-bg:#130b2e;--input-bg:#1b1240;--card-bg:#130b2ecc;--card-border:#c084fc33;--neon-cyan:#c084fc;--neon-purple:#8b5cf6;--neon-pink:#e879f9;--rb:linear-gradient(90deg,#8b5cf6,#c084fc,#e879f9,#6366f1,#8b5cf6);--rb-conic:conic-gradient(from var(--rb-a),#8b5cf6,#c084fc,#e879f9,#6366f1,#8b5cf6)}
html[data-theme="crimson"]{--bg-color:#130607;--sidebar-bg:#1c0a0c;--input-bg:#26100f;--card-bg:#1c0a0ccc;--card-border:#ff5c5c33;--neon-cyan:#ff5c5c;--neon-purple:#e11d48;--neon-pink:#ff7a59;--rb:linear-gradient(90deg,#ff2a2a,#e11d48,#ff7a59,#fb7185,#ff2a2a);--rb-conic:conic-gradient(from var(--rb-a),#ff2a2a,#e11d48,#ff7a59,#fb7185,#ff2a2a)}
html[data-theme="gold"]{--bg-color:#0f0d06;--sidebar-bg:#17140a;--input-bg:#211c0d;--card-bg:#17140acc;--card-border:#fcd34d33;--neon-cyan:#fcd34d;--neon-purple:#f59e0b;--neon-pink:#fde68a;--rb:linear-gradient(90deg,#fcd34d,#f59e0b,#fde68a,#d97706,#fcd34d);--rb-conic:conic-gradient(from var(--rb-a),#fcd34d,#f59e0b,#fde68a,#d97706,#fcd34d)}
html[data-theme="mono"]{--bg-color:#0c0d10;--sidebar-bg:#121419;--input-bg:#1b1e26;--card-bg:#121419cc;--card-border:#e5e7eb33;--neon-cyan:#e5e7eb;--neon-purple:#9ca3af;--neon-pink:#d1d5db;--rb:linear-gradient(90deg,#f3f4f6,#9ca3af,#e5e7eb,#6b7280,#f3f4f6);--rb-conic:conic-gradient(from var(--rb-a),#f3f4f6,#9ca3af,#e5e7eb,#6b7280,#f3f4f6)}
html[data-theme] body{background-color:var(--bg-color)!important}
html[data-theme] .navbar,html[data-theme] .sidebar{background:var(--sidebar-bg)!important}
html[data-theme] .sidebar-item.active-menu{background:linear-gradient(90deg,color-mix(in srgb,var(--neon-cyan) 28%,transparent),color-mix(in srgb,var(--neon-purple) 24%,transparent))!important}
#thm-ov{position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:100000;display:flex;align-items:center;justify-content:center;padding:16px;backdrop-filter:blur(4px)}
#thm-box{background:#14121d;border:1px solid rgba(255,255,255,.12);border-radius:18px;padding:18px;width:100%;max-width:360px;color:#fff;font-family:inherit}
#thm-box h3{margin:0 0 12px;font-size:15px}#thm-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
#thm-grid button{background:none;border:2px solid transparent;border-radius:14px;padding:6px 2px;color:#cbd0dc;font-size:11px;cursor:pointer}#thm-grid button.on{border-color:#fff}
#thm-grid i{display:block;width:44px;height:44px;border-radius:50%;margin:0 auto 5px;border:2px solid rgba(255,255,255,.25)}
/* ===== PLUS v3 premium components ===== */
.pz-card{background:linear-gradient(160deg,rgba(255,255,255,.06),rgba(255,255,255,.015));border:1px solid rgba(255,255,255,.09);border-radius:18px;padding:16px;margin:0 0 14px;box-shadow:0 10px 30px rgba(0,0,0,.28);backdrop-filter:blur(8px)}
.pz-ct{font-weight:800;font-size:14px;letter-spacing:.3px;margin-bottom:10px;display:flex;align-items:center;gap:8px}.pz-ct i{color:var(--neon-cyan,#00e5ff)}
.pz-muted{color:var(--text-muted,#9aa0b5);font-size:12.5px;line-height:1.5}
.pz-btnrow{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}
.pz-btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;padding:11px 16px;border-radius:12px;border:0;font-weight:800;font-size:13px;letter-spacing:.3px;cursor:pointer;color:#001018;background:linear-gradient(135deg,#00e5ff,#7c5cff);box-shadow:0 6px 18px rgba(0,229,255,.25);transition:transform .15s,filter .15s}
.pz-btn:hover{filter:brightness(1.1);transform:translateY(-1px)}.pz-btn:active{transform:scale(.97)}
.pz-btn.ghost{background:rgba(255,255,255,.07);color:#fff;border:1px solid rgba(255,255,255,.14);box-shadow:none}
.pz-btn.tg{background:linear-gradient(135deg,#2aabee,#1c7ed6);color:#fff}.pz-btn.wa{background:linear-gradient(135deg,#25d366,#128c7e);color:#fff}.pz-btn.full{width:100%}
.pz-mini{border:1px solid rgba(255,255,255,.14);background:rgba(255,255,255,.06);color:#fff;border-radius:9px;width:32px;height:32px;cursor:pointer;flex:none}
.pz-tabs{display:flex;gap:6px;background:rgba(255,255,255,.05);padding:5px;border-radius:14px;margin-bottom:14px;overflow-x:auto}
.pz-tabs button{flex:1;white-space:nowrap;border:0;background:transparent;color:#9aa0b5;padding:10px 12px;border-radius:10px;font-weight:800;font-size:12.5px;cursor:pointer}
.pz-tabs button.on{background:linear-gradient(135deg,#00e5ff,#7c5cff);color:#001018}.pz-tabs.sm button{padding:7px 10px;font-size:12px}
.pz-fld{margin-bottom:12px}.pz-fld label{display:block;font-size:12px;color:#9aa0b5;margin-bottom:6px;font-weight:700}
.pz-pwrow,.pz-copyrow{display:flex;gap:8px;align-items:stretch}
.pz-pwrow input,.pz-copyrow input,.pz-ro{flex:1;min-width:0;width:100%;background:rgba(0,0,0,.35);border:1px solid rgba(255,255,255,.12);color:#fff;border-radius:12px;padding:12px 14px;font-size:14px;outline:0}
.pz-copyrow input{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px}.pz-pwrow input:focus,.pz-copyrow input:focus{border-color:#00e5ff;box-shadow:0 0 0 3px rgba(0,229,255,.15)}
.pz-eye{width:46px;border-radius:12px;border:1px solid rgba(255,255,255,.12);background:rgba(255,255,255,.06);color:#fff;cursor:pointer}
.pz-meter{height:6px;border-radius:6px;background:rgba(255,255,255,.1);overflow:hidden;margin:8px 0 4px}.pz-meter i{display:block;height:100%;width:0;transition:width .25s}
.pz-prof{display:flex;gap:14px;align-items:center;margin-bottom:14px}.pz-prof>div:last-child{flex:1}
.pz-av{width:58px;height:58px;border-radius:18px;display:grid;place-items:center;font-size:26px;background:linear-gradient(135deg,#7c5cff,#00e5ff);color:#fff;flex:none}
.pz-grid2{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.pz-hero{display:flex;gap:14px;align-items:center;padding:18px;border-radius:20px;margin-bottom:14px;background:linear-gradient(135deg,rgba(124,92,255,.35),rgba(0,229,255,.18));border:1px solid rgba(255,255,255,.14)}
.pz-hero-i{width:54px;height:54px;border-radius:16px;display:grid;place-items:center;font-size:24px;background:rgba(255,255,255,.14);flex:none}.pz-hero-t{font-weight:800;font-size:16px;margin-bottom:4px}.pz-hero-t b{color:#2bff5a;font-size:20px}
.pz-stats{display:grid;grid-template-columns:repeat(2,1fr);gap:10px;margin:0 0 14px}
.pz-st{position:relative;overflow:hidden;background:linear-gradient(160deg,rgba(255,255,255,.07),rgba(255,255,255,.02));border:1px solid rgba(255,255,255,.09);border-radius:16px;padding:13px 14px;display:flex;flex-direction:column;gap:2px}
.pz-st i{position:absolute;right:10px;top:10px;font-size:20px;color:var(--c);opacity:.85}.pz-st b{font-size:19px;color:var(--c)}.pz-st span{font-size:11.5px;color:#9aa0b5;font-weight:700}
.pz-low{grid-column:1/-1;background:rgba(255,176,32,.12);border:1px solid rgba(255,176,32,.4);color:#ffcf70;padding:11px 14px;border-radius:14px;font-size:13px;font-weight:700;cursor:pointer}
.pz-prog{grid-column:1/-1;background:rgba(255,255,255,.05);border-radius:16px;padding:13px 14px}.pz-prog-h{display:flex;justify-content:space-between;font-size:12.5px;font-weight:700}
.pz-comm{background:linear-gradient(135deg,rgba(42,171,238,.22),rgba(124,92,255,.16));border-color:rgba(42,171,238,.35)}.pz-comm-t{font-weight:800;margin-bottom:6px}
.pz-ep{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:9px 0;border-bottom:1px dashed rgba(255,255,255,.1)}.pz-ep:last-child{border:0}
.pz-ep code{flex:1;min-width:140px;font-size:12.5px;color:#cfe;word-break:break-all}.pz-ep small{color:#8a90a5;width:100%;order:5}
.pz-m{font-size:10.5px;font-weight:900;padding:4px 8px;border-radius:7px;letter-spacing:.5px}.pz-m.GET{background:rgba(43,255,90,.16);color:#2bff5a}.pz-m.POST{background:rgba(255,176,32,.18);color:#ffb020}
.pz-keys-hidden .key-display-box{filter:blur(7px);transition:filter .2s;user-select:none}.pz-keys-hidden .key-display-box:hover{filter:none;user-select:text}
@media(min-width:700px){.pz-stats{grid-template-columns:repeat(4,1fr)}#pz-rf-stats{grid-template-columns:repeat(3,1fr)}}
</style>
<script>
/* panel themes (user + admin share the same choice) */
(function () {
  var SW = {"rainbow": ["Rainbow", "conic-gradient(#ff2a2a,#ffe600,#2bff5a,#00e5ff,#b516ff,#ff2a2a)"], "ocean": ["Ocean", "linear-gradient(135deg,#06121f 0%,#3b82f6 55%,#22d3ee 100%)"], "emerald": ["Emerald", "linear-gradient(135deg,#06140e 0%,#10b981 55%,#34d399 100%)"], "sunset": ["Sunset", "linear-gradient(135deg,#160a08 0%,#f43f5e 55%,#fb923c 100%)"], "royal": ["Royal", "linear-gradient(135deg,#0d0820 0%,#8b5cf6 55%,#c084fc 100%)"], "crimson": ["Crimson", "linear-gradient(135deg,#130607 0%,#e11d48 55%,#ff5c5c 100%)"], "gold": ["Gold", "linear-gradient(135deg,#0f0d06 0%,#f59e0b 55%,#fcd34d 100%)"], "mono": ["Graphite", "linear-gradient(135deg,#0c0d10 0%,#9ca3af 55%,#e5e7eb 100%)"]}, KEY = 'panel_theme_v2';
  function apply(k) { var h = document.documentElement; if (!k || k === 'rainbow' || !SW[k]) h.removeAttribute('data-theme'); else h.setAttribute('data-theme', k); try { var m = document.querySelector('meta[name=theme-color]'); if (m) m.content = getComputedStyle(h).getPropertyValue('--bg-color') || '#0b0a12'; } catch (e) {} }
  try { apply(localStorage.getItem(KEY)); } catch (e) {}
  window.openThemes = window.cycleTheme = function () {
    if (document.getElementById('thm-ov')) return;
    var cur = ''; try { cur = localStorage.getItem(KEY) || 'rainbow'; } catch (e) {}
    var ov = document.createElement('div'); ov.id = 'thm-ov';
    ov.innerHTML = '<div id="thm-box"><h3>Choose theme</h3><div id="thm-grid">' + Object.keys(SW).map(function (k) { return '<button data-k="' + k + '" class="' + (k === cur ? 'on' : '') + '"><i style="background:' + SW[k][1] + '"></i>' + SW[k][0] + '</button>'; }).join('') + '</div></div>';
    ov.onclick = function (e) { if (e.target === ov) ov.remove(); var b = e.target.closest && e.target.closest('button[data-k]'); if (b) { try { localStorage.setItem(KEY, b.dataset.k); } catch (x) {} apply(b.dataset.k); ov.remove(); } };
    document.body.appendChild(ov);
  };
})();
</script>
<link href="https://fonts.googleapis.com/css2?family=Sora:wght@600;700;800&display=swap" rel="stylesheet">
<style id="v3-css">
/* ================= ARYAN v3 "ROYAL" — premium layer (user panel) ================= */
:root{
  --v3-ink:#09060f; --v3-ink2:#140d1d; --v3-wine:#2a1030; --v3-line:rgba(255,196,110,.16);
  --v3-a:#ffb23e; --v3-b:#ff5e3a; --v3-jade:#18d8a2; --v3-ivory:#f7efe2; --v3-mut:#a79bb3;
  --v3-btn:linear-gradient(180deg,#ffc45c 0%,#ff9a2e 48%,#ff5e3a 100%);
  --v3-btn-sh:0 1px 0 rgba(255,255,255,.55) inset,0 -3px 0 rgba(120,30,0,.35) inset,0 10px 22px -6px rgba(255,94,58,.55),0 2px 0 #7a2410;
  --v3-btn-ink:#2b0d02;
}
html[data-theme]{--v3-a:var(--neon-cyan);--v3-b:var(--neon-purple);--v3-btn:linear-gradient(180deg,var(--neon-cyan),var(--neon-purple));--v3-btn-sh:0 1px 0 rgba(255,255,255,.4) inset,0 -3px 0 rgba(0,0,0,.3) inset,0 10px 22px -8px var(--neon-purple);--v3-btn-ink:#03101a}
html:not([data-theme]){--bg-color:#09060f;--card-bg:rgba(30,18,40,.72);--card-border:rgba(255,196,110,.16);--neon-pink:#ff9a2e;--neon-purple:#ff5e3a;--neon-cyan:#18d8a2;--sidebar-bg:#0e0816;--text-muted:#a79bb3}
html:not([data-theme]) body{background:radial-gradient(900px 500px at 85% -10%,rgba(255,94,58,.14),transparent 60%),radial-gradient(700px 480px at -10% 20%,rgba(24,216,162,.09),transparent 60%),#09060f}
body{font-family:'Poppins',system-ui,sans-serif}
.v3-h,.main-balance-val,.panel-heading,.wc-name{font-family:'Sora','Poppins',sans-serif;letter-spacing:-.01em}

/* ---- every button becomes a premium tactile button ---- */
.nb-btn,.btn-main,.lm-btn,.btn,.btn-generate,.ap-btn,.lnk-btn,.nav-red,.bk-buy,.qty-btn,.cy-ghost,.dp-tabs button,.bk-chip,.ap-chip,.lang-sw button,.px-btn,.btn-cyan,.mk-tools button,#btn-upgrade-reseller{
  position:relative;overflow:hidden;border-radius:14px!important;font-weight:700;letter-spacing:.03em;cursor:pointer;
  transition:transform .12s ease,box-shadow .2s ease,filter .2s ease;-webkit-tap-highlight-color:transparent}
.nb-btn.fill,.btn-main,.lm-btn,.btn-generate,.ap-btn,.bk-buy,.btn.btn-generate,#btn-upgrade-reseller,.v3-btn{
  background:var(--v3-btn)!important;color:var(--v3-btn-ink)!important;border:0!important;box-shadow:var(--v3-btn-sh)!important;text-shadow:0 1px 0 rgba(255,255,255,.35)}
.nb-btn:not(.fill),.cy-ghost,.lnk-btn,.dp-tabs button,.bk-chip,.ap-chip,.mk-tools button{
  background:linear-gradient(180deg,rgba(255,255,255,.07),rgba(255,255,255,.02))!important;border:1px solid var(--v3-line)!important;color:var(--v3-ivory)!important;
  box-shadow:0 1px 0 rgba(255,255,255,.08) inset,0 8px 18px -10px rgba(0,0,0,.8)}
.bk-chip.active,.ap-chip.on,.dp-tabs button.on,.lang-sw button.on{background:var(--v3-btn)!important;color:var(--v3-btn-ink)!important;border-color:transparent!important;box-shadow:var(--v3-btn-sh)!important}
.nav-red{background:linear-gradient(180deg,#ff6a5a,#d6162f)!important;color:#fff!important;border:0!important;box-shadow:0 1px 0 rgba(255,255,255,.4) inset,0 -3px 0 rgba(90,0,10,.4) inset,0 8px 18px -6px rgba(214,22,47,.6)}
.cy-ghost.green{background:linear-gradient(180deg,#3de8b6,#0fa47a)!important;color:#02241a!important;border:0!important}
.nb-btn::after,.btn-main::after,.lm-btn::after,.ap-btn::after,.v3-btn::after,.btn-generate::after,.bk-buy::after{content:"";position:absolute;top:0;left:-70%;width:45%;height:100%;background:linear-gradient(100deg,transparent,rgba(255,255,255,.55),transparent);transform:skewX(-18deg);transition:left .55s ease;pointer-events:none}
.nb-btn:hover::after,.btn-main:hover::after,.lm-btn:hover::after,.ap-btn:hover::after,.v3-btn:hover::after,.btn-generate:hover::after,.bk-buy:hover::after{left:130%}
.nb-btn:active,.btn-main:active,.lm-btn:active,.ap-btn:active,.v3-btn:active,.btn-generate:active,.bk-buy:active,.cy-ghost:active,.lnk-btn:active{transform:translateY(2px) scale(.985);filter:brightness(.95)}
button:disabled{opacity:.55;filter:grayscale(.4);cursor:not-allowed}
button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--v3-a);outline-offset:2px}
.qty-btn{background:linear-gradient(180deg,#2c1c38,#1b1024)!important;border:1px solid var(--v3-line)!important;color:var(--v3-a)!important}
input,textarea,select{border-radius:12px!important}
.lm-field input,.ap-input,.input-group input,.input-group textarea{background:rgba(255,255,255,.04)!important;border:1px solid var(--v3-line)!important;color:var(--v3-ivory)!important}
.lm-field input:focus,.ap-input:focus,.input-group input:focus{border-color:var(--v3-a)!important;box-shadow:0 0 0 3px rgba(255,178,62,.18)!important}

/* ---- cards ---- */
.wc-card,.stat-mini-card,.stat-wide-card,.nb-card,.generator-card,.glass,.ap-card,.bk-fbox,.leaderboard-table-wrapper,.quick-card{
  border:1px solid var(--v3-line)!important;border-radius:20px!important;background:linear-gradient(160deg,rgba(255,255,255,.055),rgba(255,255,255,.015))!important;box-shadow:0 18px 40px -22px rgba(0,0,0,.9),0 1px 0 rgba(255,255,255,.06) inset!important}
.main-balance-box{border-radius:26px!important;border:1px solid rgba(255,196,110,.35)!important;background:radial-gradient(120% 140% at 100% 0%,rgba(255,94,58,.35),transparent 55%),radial-gradient(90% 120% at 0% 100%,rgba(24,216,162,.22),transparent 55%),linear-gradient(160deg,#241030,#120a1b)!important;box-shadow:0 26px 60px -24px rgba(255,94,58,.55)!important}
.main-balance-val{background:linear-gradient(180deg,#fff,#ffd9a0 60%,#ffb23e)!important;-webkit-background-clip:text!important;background-clip:text!important;color:transparent!important;-webkit-text-fill-color:transparent!important}
.panel-heading{font-size:22px;font-weight:800;margin:6px 0 14px}
.sidebar{background:linear-gradient(180deg,#120a1b,#09060f)!important;border-right:1px solid var(--v3-line)!important}
.sidebar-item{border-radius:12px!important;margin:3px 8px!important}
.sidebar-item.active-menu{background:linear-gradient(90deg,rgba(255,178,62,.22),rgba(255,94,58,.06))!important;box-shadow:inset 3px 0 0 var(--v3-a)!important;color:var(--v3-ivory)!important}
.navbar{background:rgba(9,6,15,.82)!important;backdrop-filter:blur(14px);border-bottom:1px solid var(--v3-line)!important}

/* ---- v3 blocks ---- */
.v3-wrap{margin:14px 0}
.v3-row{display:flex;gap:10px;flex-wrap:wrap}
.v3-btn{border-radius:14px;padding:13px 18px;font-size:14px;font-weight:800;display:inline-flex;align-items:center;justify-content:center;gap:8px;cursor:pointer;border:0}
.v3-btn{position:relative;overflow:hidden}.v3-btn.block{width:100%}
.v3-btn.ghost{background:rgba(255,255,255,.06)!important;color:var(--v3-ivory)!important;border:1px solid var(--v3-line)!important;box-shadow:none!important;text-shadow:none}
.v3-btn.jade{background:linear-gradient(180deg,#46f0bf,#0fa47a)!important;color:#02241a!important}
.v3-btn.sm{padding:8px 12px;font-size:12px;border-radius:11px}
.v3-top{display:grid;grid-template-columns:minmax(0,1fr);gap:10px;margin:12px 0}
.v3-topup{border-radius:22px;padding:16px;background:linear-gradient(160deg,rgba(255,178,62,.14),rgba(255,94,58,.06));border:1px solid rgba(255,178,62,.35)}
.v3-topup h4{font-size:15px;margin-bottom:4px;color:var(--v3-ivory)}
.v3-topup p{font-size:12px;color:var(--v3-mut);margin-bottom:12px}
.v3-amts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin-bottom:10px}
.v3-amts button{padding:11px 0;font-size:14px;font-weight:800;border-radius:12px;border:1px solid var(--v3-line);background:rgba(255,255,255,.06);color:var(--v3-ivory);cursor:pointer}
.v3-amts button:active{transform:scale(.96)}
.v3-amts button.hot{background:var(--v3-btn);color:var(--v3-btn-ink);border:0;box-shadow:var(--v3-btn-sh)}
.v3-custom{display:flex;gap:8px}
.v3-custom input{flex:1;padding:12px 14px;font-size:15px;min-width:0;background:rgba(255,255,255,.06);border:1px solid var(--v3-line);color:var(--v3-ivory)}.v3-custom input::placeholder,.v3-find::placeholder,.v3-sheet input::placeholder{color:var(--v3-mut)}.v3-custom .v3-btn{flex:none}.pz-low{display:none!important}.v3-card,.v3-rank,.v3-topup,.v3-low{min-width:0}
.v3-low{display:none;border-radius:18px;padding:14px;background:linear-gradient(120deg,rgba(255,94,58,.22),rgba(255,178,62,.1));border:1px solid rgba(255,94,58,.5);gap:12px;align-items:center;justify-content:space-between}
.v3-low.show{display:flex}
.v3-low b{display:block;font-size:14px}.v3-low span{font-size:12px;color:var(--v3-mut)}
.v3-acts{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
.v3-act{border-radius:18px;padding:12px 4px;text-align:center;background:linear-gradient(160deg,rgba(255,255,255,.07),rgba(255,255,255,.02));border:1px solid var(--v3-line);cursor:pointer;color:var(--v3-ivory);font-size:11px;font-weight:700;box-shadow:0 10px 22px -14px #000}
.v3-act i{display:block;font-size:20px;margin-bottom:6px;color:var(--c,var(--v3-a))}
.v3-act:active{transform:scale(.96)}
.v3-rank{border-radius:20px;padding:16px;border:1px solid var(--v3-line);background:linear-gradient(150deg,rgba(24,216,162,.12),rgba(255,255,255,.02))}
.v3-rank-h{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}
.v3-rank-h b{font-size:16px}.v3-rank-h small{color:var(--v3-mut)}
.v3-bar{height:9px;border-radius:99px;background:rgba(255,255,255,.08);overflow:hidden}
.v3-bar i{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,var(--v3-jade),var(--v3-a));transition:width .6s}
.v3-card{border-radius:20px;padding:16px;border:1px solid var(--v3-line);background:linear-gradient(160deg,rgba(255,255,255,.055),rgba(255,255,255,.015))}
.v3-card h4{font-size:14px;font-weight:800;margin-bottom:10px;display:flex;align-items:center;gap:8px}
.v3-chart{display:flex;align-items:flex-end;gap:7px;height:96px}
.v3-chart div{flex:1;text-align:center;font-size:10px;color:var(--v3-mut);display:flex;flex-direction:column;justify-content:flex-end;height:100%}
.v3-chart i{display:block;border-radius:7px 7px 3px 3px;background:linear-gradient(180deg,var(--v3-a),var(--v3-b));min-height:4px;margin-bottom:4px}
.v3-feed{display:flex;flex-direction:column;gap:8px}
.v3-feed div{display:flex;justify-content:space-between;gap:10px;align-items:center;padding:10px 12px;border-radius:14px;background:rgba(255,255,255,.04);font-size:12px}
.v3-feed small{display:block;color:var(--v3-mut);font-size:11px}
.v3-pos{color:var(--v3-jade);font-weight:800}.v3-neg{color:#ff7a6a;font-weight:800}
.v3-two{display:grid;grid-template-columns:minmax(0,1fr);gap:12px}
/* dock */
#v3-dock{position:fixed;left:50%;transform:translateX(-50%);bottom:max(10px,env(safe-area-inset-bottom));width:min(94vw,480px);z-index:900;display:none;grid-template-columns:repeat(5,1fr);align-items:end;padding:8px 6px;border-radius:24px;background:rgba(18,10,27,.9);backdrop-filter:blur(16px);border:1px solid var(--v3-line);box-shadow:0 18px 40px -10px #000}
#v3-dock.on{display:grid}
#v3-dock button{background:none;border:0;color:var(--v3-mut);font-size:10px;font-weight:700;padding:6px 0;display:flex;flex-direction:column;align-items:center;gap:4px;cursor:pointer;box-shadow:none!important}
#v3-dock button i{font-size:18px}
#v3-dock button.on{color:var(--v3-a)}
#v3-dock .mid{transform:translateY(-16px)}
#v3-dock .mid i{width:52px;height:52px;border-radius:50%;display:grid;place-items:center;background:var(--v3-btn);color:var(--v3-btn-ink);box-shadow:var(--v3-btn-sh);font-size:20px}
#v3-dock .mid span{margin-top:-2px;color:var(--v3-a)}
.container{padding-bottom:110px!important}
.float-tg{bottom:96px!important}
#v3-wa{position:fixed;right:16px;bottom:158px;width:48px;height:48px;border-radius:50%;display:none;place-items:center;background:linear-gradient(180deg,#3de57f,#12a24f);color:#fff;font-size:24px;z-index:880;border:0;box-shadow:0 10px 22px -6px rgba(18,162,79,.7);cursor:pointer}
/* sheet */
.v3-sheet-ov{position:fixed;inset:0;background:rgba(5,3,9,.72);backdrop-filter:blur(6px);z-index:10005;display:flex;align-items:flex-end;justify-content:center}
.v3-sheet{width:min(100%,520px);border-radius:26px 26px 0 0;padding:20px 18px calc(20px + env(safe-area-inset-bottom));background:linear-gradient(180deg,#1d1128,#0e0816);border:1px solid var(--v3-line);animation:v3up .25s ease}
@keyframes v3up{from{transform:translateY(40px);opacity:0}to{transform:none;opacity:1}}
.v3-sheet h3{font-size:18px;margin-bottom:6px}.v3-sheet p{font-size:13px;color:var(--v3-mut);margin-bottom:12px}
.v3-sheet input{width:100%;padding:13px 14px;font-size:16px;margin-bottom:10px;background:rgba(255,255,255,.05);border:1px solid var(--v3-line);color:var(--v3-ivory)}
/* support hub */
.v3-chs{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.v3-ch{border-radius:18px;padding:14px;display:flex;flex-direction:column;gap:6px;cursor:pointer;border:1px solid var(--v3-line);background:linear-gradient(160deg,rgba(255,255,255,.07),rgba(255,255,255,.02));color:var(--v3-ivory);text-align:left}
.v3-ch i{font-size:22px;color:var(--c)}.v3-ch b{font-size:14px}.v3-ch small{font-size:11px;color:var(--v3-mut)}
.v3-ch:active{transform:scale(.97)}
.v3-faq details{border-radius:14px;background:rgba(255,255,255,.04);padding:12px 14px;margin-bottom:8px;border:1px solid var(--v3-line)}
.v3-faq summary{font-weight:700;font-size:13px;cursor:pointer;list-style:none}
.v3-faq p{font-size:12.5px;color:var(--v3-mut);margin-top:8px;line-height:1.6}
.v3-chips{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px}
.v3-chips button{padding:8px 12px;border-radius:99px;font-size:12px;font-weight:700;border:1px solid var(--v3-line);background:rgba(255,255,255,.05);color:var(--v3-ivory);cursor:pointer}
/* resellers */
.v3-tiles{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:12px}
.v3-tile{border-radius:18px;padding:14px;border:1px solid var(--v3-line);background:linear-gradient(160deg,rgba(255,255,255,.06),rgba(255,255,255,.015))}
.v3-tile b{display:block;font-size:22px;font-family:'Sora',sans-serif}.v3-tile small{color:var(--v3-mut);font-size:11px}
.v3-ur{border-radius:20px;padding:14px;margin-bottom:10px;border:1px solid var(--v3-line);background:linear-gradient(160deg,rgba(255,255,255,.06),rgba(255,255,255,.015))}
.v3-ur-h{display:flex;gap:12px;align-items:center}
.v3-av{width:44px;height:44px;border-radius:14px;display:grid;place-items:center;font-weight:800;background:var(--v3-btn);color:var(--v3-btn-ink);flex:none}
.v3-ur-h b{font-size:15px}.v3-ur-h small{display:block;color:var(--v3-mut);font-size:11px}
.v3-badge{margin-left:auto;font-size:10px;font-weight:800;padding:4px 9px;border-radius:99px;background:rgba(255,255,255,.08);color:var(--v3-mut)}
.v3-badge.res{background:rgba(255,178,62,.18);color:var(--v3-a)}
.v3-ur-m{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin:12px 0}
.v3-ur-m div{background:rgba(255,255,255,.04);border-radius:12px;padding:8px;text-align:center}
.v3-ur-m b{display:block;font-size:14px}.v3-ur-m small{font-size:10px;color:var(--v3-mut)}
.v3-find{width:100%;padding:12px 14px;margin-bottom:10px;background:rgba(255,255,255,.05);border:1px solid var(--v3-line);color:var(--v3-ivory)}
/* auth extras */
.v3-auth-hero{text-align:center;margin:0 0 12px}
.v3-auth-hero b{display:block;font-family:'Sora',sans-serif;font-size:17px;color:var(--v3-ivory)}
.v3-auth-hero span{font-size:12px;color:var(--v3-mut)}
.v3-trust{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:12px 0}
.v3-trust div{display:flex;gap:8px;align-items:center;font-size:11px;font-weight:600;padding:8px 10px;border-radius:12px;background:rgba(255,255,255,.05);border:1px solid var(--v3-line);color:var(--v3-ivory)}
.v3-trust i{color:var(--v3-jade)}
.v3-socials{display:flex;gap:8px;justify-content:center;margin:10px 0}
.v3-socials a,.v3-socials button{width:42px;height:42px;border-radius:14px;display:grid;place-items:center;background:rgba(255,255,255,.07);border:1px solid var(--v3-line);color:var(--v3-ivory);font-size:18px;cursor:pointer;text-decoration:none}
.v3-eye{position:absolute;right:12px;top:50%;transform:translateY(-50%);background:none;border:0;color:var(--v3-mut);font-size:15px;cursor:pointer;box-shadow:none!important;width:auto!important}
.lm-field{position:relative}
.v3-meter{height:6px;border-radius:9px;background:rgba(255,255,255,.1);overflow:hidden;margin:-4px 0 10px}
.v3-meter i{display:block;height:100%;width:0;transition:width .3s,background .3s}
.v3-meter-t{font-size:11px;color:var(--v3-mut);margin:-4px 0 8px;text-align:right}
.v3-chips button.on{background:var(--v3-btn);color:var(--v3-btn-ink);border:0;box-shadow:var(--v3-btn-sh)}.v3-sort{display:flex;gap:8px;overflow-x:auto;padding-bottom:6px}
.v3-sort button{white-space:nowrap}
@media (min-width:700px){.v3-two{grid-template-columns:repeat(2,minmax(0,1fr))}#v3-dock{display:none!important}.container{padding-bottom:30px!important}.float-tg{bottom:20px!important}#v3-wa{bottom:84px}}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}

</style>
</head>
<body>
    <div id="maint-overlay">
        <div class="maint-card">
            <div class="maint-orbit"><div class="maint-ring"><i class="fas fa-tools"></i></div></div>
            <div class="maint-badge"><span class="maint-dot"></span> Maintenance Mode</div>
            <div class="maint-t">Site Under Maintenance</div>
            <div class="maint-m" id="maint-msg">Hum kuch improvements kar rahe hain. Thodi der baad wapas aayein.</div>
            <div class="maint-bar"><span></span></div>
        </div>
    </div>

<script>
/* loader safety net: classic (non-module) script, so it still runs if the Firebase modules fail to load */
(function () {
  var hide = function () { var l = document.getElementById('loader'); if (l) l.classList.add('hidden'); };
  setTimeout(hide, 8000);
  window.addEventListener('error', function () { setTimeout(hide, 2500); });
  window.addEventListener('unhandledrejection', function () { setTimeout(hide, 2500); });
})();
</script>
<div id="loader">
    <div class="sv-card">
        <div class="sv-title">Security<br>Validation</div>
        <div class="sv-ring-wrap">
            <svg class="sv-ring" viewBox="0 0 100 100">
                <defs>
                    <linearGradient id="svGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                        <stop offset="0%" stop-color="#a020f0"/>
                        <stop offset="100%" stop-color="#ffd42a"/>
                    </linearGradient>
                </defs>
                <circle class="sv-track" cx="50" cy="50" r="42"/>
                <circle class="sv-arc" cx="50" cy="50" r="42"/>
            </svg>
        </div>
        <div class="sv-text">Syncing security keys...</div>
        <div class="sv-bar"><span></span></div>
    </div>
</div>

<div id="toast-container"></div>

<div id="auth-screen">
    <canvas id="auth-canvas"></canvas>

    <div class="lm-card" id="login-box">
        <div class="cy-ring"><img src="data:image/webp;base64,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" alt="𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩"></div>
        <h1 class="cy-brand">𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩</h1>
        <div class="cy-sub">Login Account</div>
        <div class="cy-ref hidden" data-ref-banner></div>
        <div class="lm-field"><input id="login-username" placeholder="USER NAME / EMAIL" type="text" autocomplete="username"/></div>
        <div class="lm-field"><input id="login-pass" placeholder="PASSWORD" type="password" autocomplete="current-password"/></div>
        <button class="lm-btn" id="btn-login">Login Now</button>
        <p class="lm-toggle" style="margin-top:10px"><span onclick="pxForgot()">Forgot password?</span></p>
        <div class="cy-or"><span>OR</span></div>
        <button class="cy-ghost px-google" type="button" onclick="pxGoogle()"><svg width="16" height="16" viewBox="0 0 48 48" style="vertical-align:-3px;margin-right:8px"><path fill="#FFC107" d="M43.6 20.1H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.2 8 3l5.7-5.7C34 6.1 29.3 4 24 4 13 4 4 13 4 24s9 20 20 20 20-9 20-20c0-1.3-.1-2.6-.4-3.9z"/><path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.8 1.2 8 3l5.7-5.7C34 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/><path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-8l-6.5 5C9.5 39.6 16.2 44 24 44z"/><path fill="#1976D2" d="M43.6 20.1H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C37 39.2 44 34 44 24c0-1.3-.1-2.6-.4-3.9z"/></svg>CONTINUE WITH GOOGLE</button>
        <button class="cy-ghost" onclick="openLink('howToBuyUrl')"><i class="fas fa-play"></i> HOW TO BUY AND HOW TO USE</button>
        <button class="cy-ghost green" onclick="openLink('donateUrl')">DONATE MONEY FOR ANY HELP ❤️</button>
        <p class="lm-toggle">New User? <span id="go-to-signup">Create Account</span></p>
        <p class="lm-foot">© 2026 𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩 PANEL SYSTEM</p>
    </div>

    <div class="lm-card hidden" id="signup-box">
        <div class="cy-ring"><img src="data:image/webp;base64,UklGRiI3AABXRUJQVlA4IBY3AAAQ/ACdASpAAUABPlEijkSjoiEVaRZcOAUEsaIqDQ7QVNRskAZ4/6vnmXd/Z/k/2ueJvbvnFOu+s/9e+wd+rn6+9ifzh/uB6pfmv+pL/b+q39HDzWPWC/d39r/aU0+uW/zc/oeG/nJ+zTEjkfvjIa9V+hB+Vf0r/ccRsOJmA/V9GZnM/0vUQ8a7TV9kewn04EUSb0P7/AfH3xwf3zDc9WWTjYJ2YTOv8pt0sqLvqmqjnt4TOSNophvPjaKFhfrym2F1KpEhi+mAHj+LyBETzYgmHS7+TL6Pw+GKvyaO1l/r25wsCdGbdeKUMNyatrOECchQuryO6kqB49l7mHwZ/MP2BkuCBupK8flBDXgCoHaH52AL+Jed8t0UuskwWr2DCoyDnvEBDYv277yI0zn4y9kvZ/sk2p7FoqqRtkf8l5yWsB2UcWeekrY0CjgsYcgdx/cHBRDkthV6WQZjHeDmOiBr+nfPZM/ngR9viwmt/7Tp3BrboWhFgGRPRXazhtYDrf5PCwwIu5lTYVWr0ZmI8r+wNKgEXQSbtQWjfoceWMoQOZTtoMuMBPAmB9OvtJZU0Y66DR9Wz/Pj51RMsOGei1V8/o0eP9yk9cemmRSf3iOglut1+Yj7IZ73KNpNDxFCxct8BT5wsqzelX2YiHjSItsUpn4jUXXlsc7nmXquHY2uwwIC7bKJeZMq+lYrwmYqmxy/3p/g9qDzcJWhz3lE8w+o4z/+psBMZi9D9Rhzf/CXNRTBhAxo1TqCVReWaMMxjMjVnJBN8kZyE0+VJjn4jU+y/ROCUr3DSL4xR3ioRsaZI/Zkf8ii9XQsF7snjL3xi05RgENrvsBEAE42m5IR5lH/M/82IIldSN0F556RAo+ifCOU2FMyvXtIUVAVbEWHU4xvdnaWl2uyyljRLwKka+Gu84SBzrIA2QNcESeVWAtsNR7WOhiVpheS5VuPOX2UsEvoXQpj8txMfRmcqsO+r2qxf3P/ytOsOSx6uFwYpgTX1hZydn8vdDYpxE9FxHhelTy1MD33u/kYoN5QLLR1CTOWhukd1lniQgQRC5TFRtXGL/Rg6p/JpenIHhHrHoIIw7L957Vjz3o+wYDrH5JB1wSGcSgzVYvcToz2foGmd/4naDxZezeKxgDuWEWYl7bDiZtH5gmxtTf/O50uyMBXC7F7GGir5aU+fS/OFARGN3bZwHokwRFi9jjmjxw4P6caMcJx22g4p2T3+jHtriwCy3U7/a1aPLkVbt8P2OsPEjiZKlH+1kNARbUS0EVMF140glECuhv754EI9Yk6TLQ0feDf/kbu1r8pf/LVuQfRtMTLeaJ1T9jmHrGe4tSDY9KoHHWy4mUvwy/JryPdL9Qt/4SXnehG0SefB4GlRbeBnNawnIP5P7hZaUFYrqFAcAW7y9J1qhBof2i2WEbL+h4m3mL9Vqn4yq0PFXKhtMyxOUQ1J0A8SkiUXBkMUu8XmyWyHW2RSDiALJPZvaK527h5lIYjXmjHRNeen0oYvZdJljSzaqmHxPlw5Q0VfwxGf3g3tmxEXbAuxw7QzjiSwl28Y+NDefW7vCggnGaqIhHD+UMKLaj177Z9y9K7IbuDKxD7C16ukKPEXs/w/lQjEAff0Fc8uJmaK3MnFHOGA765LfMt3+nxLWO1uyesDh7zi5dhIB6CEgObpbZbO7Te5pG0IVhIUiBIxJaZH94knzC17dAsP88i3RDwuX1Fz5bU6sN3wXaMYBfiLvzP/9xZ5/30qa0+8ttFdyvHBrIZSVGU8qD5nRSnrOZ4AWFTJ/RyE/EZVUm/j7Xk/tTwDPEWTAFgDZu8r60Q5ZAQK1t6nN18aB/DE0nQK0hPrq9RVWo/rS7N777vblUpsL48RwspUOwScF0kChyYq2cQsvI6ASNb9BjBk6nSKUgCzGZ3MJj8bHywnsuriqMC4PA6y7dJiM+Z30JMqaO5aWPcL0U2Eb0elpFM3/F3Rk9u6Rz+tkKIml5L6CSCM/zEJ7EOjk0Dzq4QAHg91tMVqvVYjXjTZimBVULywC2je1GGjsAc2J3idg/LcBz56XJpJb7IpPs/K2/v0cMT+XMPTv0BWzzJRm0pXGlCtekHKVczxoAxmyGONOtwgnRLMtNC66BiiHGVHc8D5QP6zOR7uR8h9deBNbCvfgEBJ8fwypPGS9kcb503fxvqA/WmrCQPg8TR09v/wNhh8Qr+uWJqrxvshfHXRg1sf6IJyaiffy4eeBeeKrSnkGZKprzs2Qjayg583gaIpHT1QaRH7+U47QI+FQIJOiMO9or9erLlU+yZpaEnUUpmRV3UqPKh7+Ee3GvwCPrOi6/bzX461lHC4a5sdzfJjg3xTLdQpDYGReVLu7v0Z/0tXZiJIXeDDBN3rSiE0cP3MOcYndBSYpzgz9sxC4dqAtxJzp0iMLpltUk1oqjFGIWft2E8W9GTGeH/G+HBHEFGVV/7jNo5oZ+FVUXfMNGM/JLP+Gj8J+EX9F+bK+XroHJnK21zxDHyIxH69TRExkIC7tWRGNjQ1U93sH/uhVxyh0Vo6d12+ofLsZPib7XO+Q6lv7yoLKwXnQgccJBscpFLlyYf271IsF0xrDWxTDhHMsMXRupeDVggSgsSde4Ckw15FPa84C7Dz++3a4UXTTh9tMzdXSf0Yqt07fn/2w0n3OFYv+/cexGrQklpPcZEit7AsjipWe4HDFIEbBrU9AAA/vs9wn/gQd8OduHf/FNe0n35HYnIdyJoMOr1mh7l+kO5apZ85NRw+PjQpurlRJ2PpBpJFKhbgQc1KhO6Uf87oqdBlZqAVLijiJKU1dbw9m+wDZdxZeHY3nYV1ZrvJ7RypK1L20vFHbMTGI0LeuNbl7MOMGgGnmQAtl53GKS8/zaDw6g8sf7jrDja59EuGwYZQrz2m6FvZI0UuWhYgOzWwxZpRqaKpild8SjVwjA6sNDZxaip2fLciVQD00bSXn963mt6eEOzDjXDyNKxr1Ys7BA5uYZUuwhf8Bh8gOAsWSKQ6KKJc2skrrUHU8cfwvJBoXIvsy//ohLVV6jXbeVFIUadFrISIEFOTVrmPPmrFLuRi8kvA6RADbuXTNaHf1HsVnnDxYJoFIEQbe7aytRPjCg/wAAznsAk/HCJOBdh6tYh2m/ZLwceHEoirG62eXyRCUec9JOY95LtLBWxnXwY3l62BxvblHofrB+MY2m/9GdjH1Y8EGnWPOZPQAypA0eMSqfD0V0pLi1TDOnxXWmTu0xiywkiG0TmzZg5S5DV1lWY6FVq//xdcE2OJPIHde4FI8a9H4G35koqp7EQDtp2kZt//JeQd86uBB2wZEs4rBlN6kkQDUmuE0pZXT5HghaWFK2esKY9Qhm/liVyMDAtYrEyvxn5LC29LwOeEMdiaoRytUtohRw1gJhUjgR/axHNATJuS2vi2+atlUpka6/cUf/0QZ82gWEzGLoN+XFh2TPsBxb3dK1N9lYZnjo0E1d97IFI+rppL2bSpydxZLUdSegSd7ymwtcp12Oi52Huqs3MfADeevHMAQ01v9VPZGoMQIBhBH5MzfY8o3U3vx3OPJZ8pTaJOe0c9zSLKYrJvnlIeHwdK/kIYDLiv9SOD7MjxljjmPbQNWPtDXqQD4HVGoIBmYuIgmEDH9/e5f6+nPWGPUxLi1FDNzkrjh/iIKPgQ3DAokeYk5EXtwRuy8uWSggiAtMXxJKW3xgrFZW2mqRNY27D1wXcxDmSj5Mlz/qoPwB57xEVSDyZX1PdcnIox7E66Hi1TcO1w7nlVXEo4JfpQczho/leX6kUArVhgn2ckahGtBdCvkbA5TJrmnn66P5iDYdPMea9DB87mJpfemJw/m7Ah4IEDz0el/eDDdIBMMzhTpmWO/3+niOELzGwif6xqHmY0ZPC+oMLELJXa6DxiaXUk7f3lFLPpGE2RR8QoZv3fFjV443Xw0Jw+L6/A+VMkDho96PZ7mU8WV0CMs7YjTq9r95AugqX+udXAaQ7RAKPd50fuoQAEaOW/sweXnks/mRIbDfZxxOV5a01bJ9Rg6goX8M+433ilIp1JfbH4olV3b0GARIkMrLDr3Hjd92ZqDRU+ochrvh1Y8CG/Jy+zOMrX1NW1kdmz1pjENNGlxy/wzg5Uu43wglc7Xl6boM+9rfwa6ngrqvlMB08wK/YXn+yF1K6NxdwAkABg5sVNZiX/wHNsFzmt0Jpez1FcWGnxwEyEEWCdKWB3dqP4g+jXWOe4CLze7ekU3+i3NUevIwAWYOMbjDMqH81h/QBL8SMzTiJv7Xi88k6AlBNumn24LWvk/yF2EZ7jV9gDV4aaYzYXBZLcjz54DIZHTzHL3ZpI7mcXU11tCju1bt6FWSynAgjRw7rsvytZw4sNHN5JKxfWhkxMRN1fwIK6ksHqEbj9H5bYOJpAHE9HA3gkQ3y0nFULAeSLcI+lfWmY6rkbqp+AIhvY9l0Rs9JK0TljVPUEixx4VCdqiyNouiPAboIyvLng2OwAWfrZvLqMXx2EesKxXLze7A/Mes/zvXw8VIDCCFZSm2qO47AunnY9XerUPeCaXNiHPmkniqfjSONZyTTkMsh9ZWBgPDstygOJ9fTatK1BUyOEk/+OenD3PkM8JBDqNFVYYW+qXg1kEBYgpwgiw492evJHnTDWHjtwcn+7Fa3Sg6tzhCWABwS8F0cqeU/+/ZgPnjqAVF+57mtzQGnWmx5EhJags1yw6aGjz2ji3odJd2H+IsSVrRKbUz+ruO5iaRJuv7iy7qyk2ITpxRpq0VWhRzwtMc11DNYrArh4aiTu1dJ+8dH/qqQH2/c42XebgNoG2WG5ZT1U/dKOjnGWJyWLVqu1HUUDWC8JjJeNulNeXItz11RN026UC5dH1CU9eLn6XSRQP9xb6OAkllDvwAAaxezZj3eBJBXLfKNfLPiW16zjhv/XC6niOGRS56E4oFm039YOmdbt4OS8CmofY0xj2lXWTl31u7ISDyutIrDTRimw1ksO1MqyTVjFEFQVeXikLNkNNO0nZVW7Wi9YeiHcdQG7VIR/x2u627KLBpI7BxjLf/i59aJf+Gp8Tg1KiiY6DLJjxITqqjQhsmAhXGECu6xRKXeGatRbpWPR930SL+TFYf0juuluREz+gPQWT3wqojcawdWus5jUmkP1FixPEv3SHg/j2ZcpvnQyPZmcR6SfoJi98L3qfUyPry1DsL9GXJPgASI7lBtRXteNuJbd/5yhYw2qpCV+HSq0qw5p3GTKlrl4dSYfwv5634ogJPBEyKGv35qpy6FfJYJGDovwGkWmU28UA5NTleLLqaY9gI8QPf+OdV+2Lhfjkn34/3/g9CREb3aHsbBZO/9d8poqpt3G8SfV6baNC31U1DpJZSM1gJ5KmIg6iH9VzpmqUqbUclBM/qcqF2tBB08Cz3odfEOjvRr6meBWM9EIafUn+Pob6zwjDEjKO9668zkuo16baNUaAZ6qZgLEPZNKBC3V6zCVLoI4u81vnYX5OomaSzId7srmDFTpkQceTjxXmRaWPkn4qXVZPjSS++YC+y0ZQaWhrBe2ben4x8JDj7LEurk1ro/IxF50mGKahXja+StO/BgQ9x+mqIYUzivdsuEUAZ7xX0I1Jt/dNm6hoDfITxGjjsQ/JSdI38D8Wbu2snoawWaZ+FaOJUPMiNMJrvkQ3rzgs+f5czGu/1/L0oqjHn83J2pSggnLwHZrEf0AZIBOHcTLVsmGK97TixnFJElx8lhrUYKaCT1EQnhYn7Nui6ZjpsHJcHVLsB2Z8IVwEuiJVS6PMUQ4y1WfzWw9yWCzLK+/4CaoH3+tPEPeNQQDOiwq50q2QpQmWqEIjFLl9UroQx06KcfUGJYvdzZu6JL7i7XesZH/gfKSdLrPyYkYNqqYW1cMs+TIRwWXhr121Z9I77yXpPLZkB1Ogg/egjDs4fULoQmUSA65b5nMqWtFkWcRXiFEQnk2ONgLJYAye7bkdwwO2ya6xW6FRmw2riSD5jk1iySStbLriXoztu3pnHWUUPHvS0Ej1CwEddyyGnsh6gUpbaR+bBnyDam6+wUtR1OMfEABhUdh1VKtCl9tNBo2WkoNDSuM/P1R588+TmtPj0KLbViKxsImtoQj/JCuI5OVKb/xrmBJD1It26Wn/GNtYtjfw28QyNWNyNzAeBCep2km1yGkf0wsNRTNCFSpveyl1up7sxzEpZ/BCItF/NOacKQcRi7NGArE1BMGkWb+jIrUz1hya5E2BZenhglHEhLDnFeZ1dAEaJrvfH1NiazwJ/egz7Wwcu4RCKJaC6sRyuS6zn7FVWrk8C6tjIUIHxo40T96LWH5GlZc8RMv1vsSVvYW76r0f3vULgQRjKy7dBRYXDNMebkNWerVzdcakH74sclgWUqbi3xeEuCSxiJrYIaKv/Bc86QwSisNfo+eXOBwA0K4XG9RtYpLQl1i51AMFirpwoiBEKPpfGqvFuA3BJJiTI5hRyPkbtx9RxJDVaygAE/lBUs/s9C6roO8JpkQKVpRLcfQZWrGkthlBG/vFLF2hIvACfrWgzjbz22w5Jrj3nKgBzj9IsiCPLLmBEVXfxvld8Z1nmV9qgewJWcjWQ3arfcASsrA5ym2Ek5ikEy+NrkVjpcp64IE/XW0Wj9XOALCOanT6IOxvzhK8xAxQq9pG+IC2d3AUjDzgjLjsN5VraEp3QxhItuzgZ/YFbWxc0pTkz2mqu/r166/yRe3NcsAG15/q9Xcq+q3YcceJfkz4kmURlEaZ3jrqwiBXp+MjzKzYpqUzt7g5rEV1esEl08qzYOc3dEJq2WW4wHgfA3wQDrC9BGdcriQfHW6bQO07Uc37XrPa9699aT5YORS/AhM5KhOFfFNnYjGPicFSGjOB89IK429Z0Eafx1EOAxd0I0V0MKLD5OlcL040vSQzqCRQN7rwGea3K5B9DspRf/o6Csnx+ShSdwHOHKAg+6gxdtv0ixRgclLLJD09fxgoBiPOr0ij8ni7XkTPgS0amCGbOXU0FJpvCj8H+/UdV3dfcNz9Y/vcH4lwZS2g0FafWivcj71VL0690sPBgOrT1c1P+/NseG+/kYA41XlU2JCi8/NnoPwqsVfHXbcDPAI7RNa5pSmQhEWZtKxKFdAMZq0vX6QRECeOIT3yX3nDSOBtVUXQCo8iJc9rNCkdx2rix5jb0yIPiF4efB7Enfj7SBRWB1AuStO5p0gVFMlxbY/wqqLIx3PQTpylDP6ZK9eOVB9ZBz8jpeITcrILxx9SGhMYIfogZ9oMt7mDmKmmwu8q+1akWxVOMN4t1IIK0RG7EFFsFoLV41/09QX+SJyBSmhTaIxjmtN/JTtEpqSEptMi3JDhKy9rVprbYUsM+U1k/ElTnbEE1CFXHt3ZrXH1MlbLlW7MJjo/wtuSf2AonprjBRYVa+C1+gyUC+VpDAv88ktHSNyKcv25sl3uc7SDvOn7C9EaJGBijdCzLeU+2ZieljWOwZOQMvmW990uZLql/BnQZq2/AX1tD2DSgWS7apYSk7ZJKnke0+bJ/ND+EkDMDp0TBtd2uc6c01wvZPfRlwb1EJTaANxZ34tB1hO2yWzsGwkcZEGHNLiIg/S31sI9XLjc/m+ME8VE6TENsv53aMpX8XHiRKaHBjLaKWnbpi2DiRYJoKUvAt98AMQeCX/QtTVbVIa07UTWAdQA8sPncGsq9aNCI8Y7evnOWSWA5wV+An87wvQocUi/ro2y+LCyPQ7XmE22QzywIKa7x9+oVKVetf2Rqa02zu50iDziucZkc8N7Qjj4ZfgdW8C+V7MnP7wXUJotyiL2CugxhbZBd5eTQtBByQSiIvOqHWTrt1qyBHtFp+h3aeh4ds9EqnlR+Vln7QlYDLYrlbZbfA4v/pQkaeML666QueZFgc6ABr8cA9pW0T+JFLiin6hedGW1TbYgDv3QI/qeFXAvYcIS9sKZqqR3rXPlX5VkrmwGJUSNz2Cxv04KQMImBIVU5NbN3JBCWeJvkxd0UaQ4dK/k6/VyXkNHF+VsoEZtA5DH84Z02JQctP3ZQQxN5gieeAGKK4Ybyk+SjPyRsr1nkbEB6P7w9llClDy/RDuYMd1kndj/qGC3rbH50HIDCJUJ/obbxoxrfXvGyC++9qA0S/g6rIv2DWCsKKZKr1eMnd3sNg+PdcoqQbsV8Yiw3SrdJOF/ogX44cyrx6oSH++x9R0LNrfMgICZaV7xvXptPRsoiNeX/rxNICb2AoSNAPuoxANSlfHjSCNEjyCuCvvGRcyMbYojcPgPP+19AqGPmTkKjNK2t7EKDdzd+o5y5+F/Pb3utaX5t3jR7TvCt3X2FehlUUuT+UFVUTxyfB/qvXYGCdct9GP/iWIpk6anEGWeXJgBcJAYsgMoVn7puVKyC69OuDTsZBqKZBylb5vz7VCW58rLNz7nQXipKwbmA9F870umbUpaN0vru98Gp+p6st1qqH/MgLYhYjo8s+664VdVXW7eYJhRWgTPQ36JhFXKHzK8+xHhKJnmZlYB39jaNJK5f3gCOd8w4bAFwD/QJJRfzSSoWQHZQF9oK5tkfWNljqYWpLdiYKWEgxPESPtjFFRTnMz0xwGWyfGHUhmXzp/gvqEADRKCtX6CSQYoIvtnl5bKJ3ivedIpGtV2CHUA7tuFjn9Sxwq9Cir0OuXIQ02i7Zj6Hep6kdch57eXaTW8ANMnHyvA4Xu7CmF1PAQW37B/U87+9L0eZgxn7QsccH7uTiA3IiEkx2w18tXdj+mtNYNbP52Wanexy+3xevT5gGAvYicE3Wdoe5oaYZp8xl2NSekUUXHEQ4zfr69JCR4NqL++lHs3H1PBrdZzo2CZ0pBynd5S0jaS+tSmYJQ+L/PmC46DN3gmSI4TzZGGR6kUpIGVC/z7b9mtKjAzk/HUdHvQeMH36UqD6eQncU8d72lILe4GFM3isrYTDz1atP7dKNfsWeBWTUGXe5BGmFHGw3sGWJYBIRZsPoALPCjQxrsXIrDR2BB8kNVeNjEmPVmWYN5E4yYfJ+osQWBue8qKE8Mn+quclBYaRBt2Q93GUdjHcIR4/W1Szkn0esBDGS6pjCKmKY7wuWHz3UM21xaUV5/nB8W7OeYSkBMBiYOSrE+LHZHyaafm1tfpQHnTKQtLJ9J57Kie/5Sa18fznDR7s0tkQCVuLfsttgMZEQN0PQwjmdo21jFZtV1Ixro47Cyv/iQmUlknKamfMLUeRoKWx9K1sCGQGr8O056bNeIioq8dCXZf8MmJJ94iS5ZEp9eaW9TYdvR37znWJHuDU3lyq40GImdRpqbU3EokyJpdY0ByZPs/bzEjqa7vgO3aAeddieDr4GYsCD0hRyv0fRt6y6I76c9Xn/rQyFO99L8k4JcETGRYHD5eeyNebJp8btlBqmU2X8ccGt3+/GNu1zoLdz99RwrwKXPzdN9/tEY8De3lAGyQTL//nbnmNBGp7xF6dDrcQW6RfFoYTCF+aLLmmRzQgmLH1Bfh+x4zbs9J0k6hDolZs9qYUD+iO7miQf4KKyCyoPtPTLeyoQWhSPbchh9hegMW3Y+759zxX7OOsyPsYdHJY/BNLwjXyrwjwyEgJqdcNQG8J+7xivgGe+6xDxZAiR2MKYtnPmkR0cvAQLF+4MQLI2b5k3Dmgsh8ILIXsXuBdAjI76Ex3PSNctCiuyemN8luwaiKwMn5bD2VE3qU0Q9Txr9BpnmexgSXCt6sSvKa9I4jMcLWLZQtIfi6Xo9z/Icfg/mRqAySjWQjZ9lEIcRlOimevy2iyAk5JeTsT+jiBArYflRColEg3+4LyC1/vOM0NBnlP3Uh4B0kQHFNgpfnl7A+hF6fxH76Mw7QA2OKoVbD8ZI79WcmcEcw5+IvtR86dxtokn1liwS8yg5XwtrrSGdMzOIyCeH9VbIfxgrEERYN/z37NYaLTrq1t9tGt9Jrh7EBlZB9Fr3P17nO3wIZ2a95Kf4MsMc+fhraw1pn9MGBWFbf56LmuIkW5U8gjaXOpfHqhwUGCHVa0ah0C9zgO1rb4ADELoaT3gffLaSjajKKiIaAPaq9MiQ8AiZ7W+7TTRjulf8M7rXL0aHfPiGW/uZ00HyaB6pSfY26RmNzbb1D7b8uEAprMtuHp8rDBUgelfdhI4zzp3xnyaNy1B88gIaaskbnNM3rX1h5KjZhizWejg17XEP6uJTrPMuJX2FaVa/LUQahpgScXc4f6qegKOJmfLWYxmvX7Pu/odV3c2BoE52ToMNcLVDiw4uMQiihH45TI02K4QMRVegavOF0MkLDtRs5plLRVSRZowCHAGM4H1bqUSwbyIliFX4EWWWpXtb3n3JzCiWrE9J1gA1rAFgVMRd6YD04BQE1a7CN/CrUtE5eoHfirPBnyg/b4m5Nd3tQFEj6Lf0/IHYKjiu5WqGxwkV8BHkhRTVbWsWAiano7YXcFSqgfNLu4AinbzFLW/llzWzAg9cKIuDmYKEcOa/azIdCaDEOnvrupJOJo6ORAJS2+2BZJHlMeB14vmDothgcjreySfS9t+HaX4I0+NU50LVzbo8zXtHIsvEspT4gtAIK0hSAUc1RbCBha0wz5m2P/lYZB++q7sOwr3EaeouFSPEgaKyfQBTSAx7rVLyatphYtvby3046m4v461dgFi+frmzO7JAABQfESk3DPAQoX4lefrknpTTUvvzJIp2Ynp7PqEDk8tmE2aevI/mUL8oqTjRirb4vI8T5btVl5IfZe4BMeDn6fZ427TG9ZNTCiroL7Gtgk26747duDqIMEEf3I81TzrTj7NPv2BWj9g+4cmcofqiOQ2CH05QAPvlmbPJOoV7PZAwtrH7BCaVwhnTvGqDn4100MT/YLFJNnI/IIF4RXhxVVCSAMK8GJwg2JkQWWCYWmE4GQc2C4ZVns2/8Nn488bwUd1kdK8AxdDuERG6NpzQiiYfXfbEec53GhSg/zNKeHL6ldBjL5fgKtj7SnAkeM4nfWb36EOXmGbCJszka1vD4gG75hfmR/bN75TjXM4jDPfYBIOzDc/AuvUpxvvYkv377mpc02s1t+yUVbgccoQyFf3XfWhB2N4tiOfwmtkzBC/NleDvHFPWJZeDXrXHY5oaKaECAodCuwPbd5HU5LivDuEiFyBLFNrZofkTCDY5V2cpB94Gs4FKwFKCIxxYA6yfQ4PexCc9m0PRuadju2UdYij+27YQk6HH/V1nCXCfMArfc0WS6P5Wc+MFhdCKxOV3uhKnzpAXE1s3VLiL3j5TA4PQfpzsyl8S339K5+LadfL+VU+8Vg1sKR93p2JHXc7SgIu2IhP4IdFsGyB+tfVqEK+x/kWoWDXVTXEJ3W+GGZVGXTRx/a7IwMhwcRCxc9c7IgRDOZ1OEz8Zr+dd8nzZ25COLk7I4UD5dEdHo/LlYWI3aiHPRvKFXrgb5z5oZP4Xi+ADiASDuTUBd/R50VxHAs/H1T4b2JkDZTAyBxABSKjyX0oPn+D7KsMPTb/nAtSAB3+ayiKmhyilvNRXcrXAUvobg/8uc+J1iX8d3oSDxaK0ZUhEIfe+zxjXH1M5HGyt9nOiaXu/pQP1ZKUJwlmFMMXCrRRtOv5Vfc6aHdwmYdHgz4Ip9+s4c7QzoU+9hl4OjlGG+/30Iki2mR/qhokkJUogmoIZtqYwKYLuv0AZ8UkOCiqzxEUhMpRqXEN+SjUaWHnOWkiJXcG4ZhPdWsktUqWhtwUELkynN3eLeK6pF6WM06jyj4X0hFr5sJFPKs1Fi9l0yNT4Snr3JeK9QBpSDaFRy9c4Qlj+r7V8BsOpQPOiJakUglQCIuCvKygjkVh3CLnJ9gP/zmcXeZoG377d1TzaD8zaoKTrF6AWEewfXuhTX/w3OF8hBHt/1h+6INo/BzI0yQXtcMe3DUtRUjM+RhMvizzuTFyuw2kYPs971SQqiMAt7W8qupy6eqD7gGfO5yEFUjrmxZKMGbmYxXjStvXvNxkmyyW0zWNLbiSMzTj7J2S0hyXrBXn+y2sf0WYSGkTwwswBd5SM250qKSC1fGVeFbrJCbP54hLCkgzkteqA5L+CJog/Wfm6Ihu7BeV6WRbiIc9+6TMeJctFjpXuhNDwMebA6H9AJPXtQUAvvTi1O4c9qJpsEZBjpXAEYBYiJaDqcbIYYfJ/EGzp3V+Jxpen7X4gCNmAYTOlcUWNfWaII2DZaUZmGe55CRKP3PvwsmPdrSdMG0/umGfG8+qKx4q/psgmmsptDSKSbHZY0ySYILzsHqTSd9basCTT2wm/WowyJzI/sa0+G2+JqRFjwxF+TLv2zee9zNFcdisRJ7pt0NOCkXbGty97NIbYK6rNQojFDs3Ng5r3eUPf0dXyzR8TdEjbhu2vg0y3owx3+EMujAZUv+MoBgA5SKOM81I5YZ4PoI/P33HdqHDCD8V3JtTOO5w2LJiYShpZCaNKjOE/aqIyTcWtieTmsrAIz1S7lZyAJ+UIvHhBv4aXTiivwAtDTPsX8Sfxw37xaA4V4Gm5yXRGEfQTw5k3V5aNMnto3/IEgj/3HyK3qZekyTnCaHyG9nn0LGW+8AjQtNteN2REpdkprMrFRJh3mx4NrSGeeaGOp/EL7bSc95ng/t90ZK+Np6i3a8e9pU2iOEKivWO3FAmfeGWlTFMPHDzmm40nkfvAIPR6heP62YXu3+UCA0Hs0zfYZxPCgZP8VExPuvEDdG0znxwJuxuuGjsVaV0D9wV57OA2CVA/XVcX7EnaSefcOICAI6W2ayQddMRxZ06cylAa74DECaRZyCtN+EZyqk80bqxoLL9oYaWPi7c9clvlNSacF8i8AfsO0K6CXqH/DKA6GEcRt7w7cwy5oxcLptC2UDnVLTHxxHC+OukWaipr5tNvbkrHIKIWY0/NoOIkKC98yy4rASmS87tTqvq9zaXXRzjBNSzmhjMokcwn4ivlimBcbxhrOUyttnAj4AOqB3IMMAYe8KmyW6jorQApI/rrftP80G7iivSeX+0V2gGtMagMK9sdEoAYQbV7YbCjoNeqmH+fjAQbXAdi4Kx6pPbhH4v4JoTlpxYyeYSERAOu5WJILUTNgQpLjgljCI8RuKN7z64vJx4yjxPnpZ4JMLk0njD0yvonZ3DEHq4FWkbh5QVUCG1ymIVcwLslu9aepsd7spsstCb997VqlpYxxMvDV3gf/bQWOvLVbH1FIwd9Y0WFO0uuw+Thj5eXvYF3/fhDsI7g2QG68JTo/nJxifevFpf5GDnopuyEBwEAdBBKbRKbggnecUHWcLD8N95UfPPwn0YZAMxBFXS9OwzAix26EQ23oaYsrBvvIR74yUiVuwRPHSnOlnfKjV0MNvzEatI72EpZAsfunf3UxaQvoVsDGZfVSiERkO12S4bu8k4e51GwzaXt+H6EeKqw09JtAMVVsAYEM1fON0hPuKqEQcKdWH2joU21QEZXeTVwbnqzgJbwCBAnFU0aTCOYKeUcX8FBOU/AmuadFo+hNmqvfsAZaDu7PaWYO0cus2QI7+ybDvXOUjs4311X9BxpzMVGMfQ8u2R2KGHv1CkcvObFEJ+omoPB47MMNgEei3UVBH/YZvdMFFYrPFKYBTgfnQ60g3BUBCPUzho5yTDC7Uhwrr7kTehRAibP70u1J5johcnVaCZTRuYypWIURPH6xcYJGPdwYzjcwMURrqfGORnwm39IzhRMKYVhx23eUvbCog2rJ++Lhut16+LHuXfcV86sDkPUUuhG65n7bAOgQgW0JyM3yLz1vYY9mWJwnboE/bLwbVDhFtF6HoEMJ5PIM7Y2PfQAccux7mlJcSbf+ykLlMZ0BANqgy6GLoKPftVv+Jgfrb1+xjGi6uwglUv2B+MhvB+GFpg8lRfJnc8tz5cfzWk6z3T8QCf6GOXrDWPSmMH2d1kVuwavv034Hujgc36OBujFoJ9hhLHYE1ECKge0N5TWcrvSFSGKq0CTXOpNiRc1dDQ3M6aMt+ZAa2GqGy9AB9C6Arclnzbc961nlbkbBXqpQ46fhiG5WTDS1lipDTWl4oLTP07qvbLB+N8yBrjIBhlgqxHy0wme9HHrEnmf35j/jnv2jDPx+rQ2Fd3lZQvVBP5b6gjaeryNcb7LJBEO7uLlnmxJXfTH+jSo7MPWi5MZzmv0hkv81nr29ZtIV7s2NS9N6ExA8hhaIz+D63WKFj19oULaqPXkxhid6tICFD7GdoZ76ej0W+lBZs9S32TIb289/n9DOvyEiSMceDRHcgGtSAV6lhT6Cm4B1FYRFcYovGFjU3DspbXM6Z2Zz4oRI3OE2TLipj89g0S4IXfVgiiytBEU9hgwL5ao9cUQoypdAoZn647qDatWl/hnpj/pCazu9wqw3xMecb0sKbQlxwkHjNnLne2c1oLU3ft6jKLpoZX454YBwvDdWnO9/FvSQTj61dGHIbVixS49yeySIo9StBxpheT5P5jZuEfRcLU3XSJW32bOcLCBZJyMp/TBBv3+CI5YJI7zzoUL+LJh7oAC0E2Y1IDbpBf57PCd2TXuAiu8GCUx2C7rNVwSkodwYfK/X6ob8W3T8dBCcvXFPz7x5yrFB/jWUOsbbA3fvn4W0pJgT/ROkkoLNY8gfyhFF67pEis7w8sL4XEdMTjrqd+n40X2YT7y26EPDmRVB18XsDFo2jREV6/tgEqbnQWk6/GdUWH7ViEe03PlV16MAI3HEj6buafhKKaAFeTCZeXUWmONHfD9JDBM/y+vL0VbZXpVENUxl2NQ1uarq3XRdUKOUlQQqvOdHRt54AE0xSRl8EDa/Qnf4kj5+QjQuiQ0hdRZK25BacOkzct62h6EKlOR3Ru78fjyMg+mMIASqpJ51KGebThBndJbPbxE/hMH2qDQFYwS2adh1JO3YTYcvks9xwt09G7rMjlGetuGyZngajPZqGxm1ioOG///XSEaaWa0Pu88JtteV4aswdPwWZblIlUgoBq0bXn2w26YohRj4tY8H4FUz9/yThRE8ctubuBRmdnkFIbZB+V87/wefi0P8eFZA9Y34EAFqf48COKp95d4Aa86Vf9e+fSoe8GwAz2V46ehFUaUIU+YAs5Ee2Ps6dGFrhQw0bSdUjrPdUjG7+sAQK4t7r08v7JrfkmLDG3UZkCW8S433R6A+DLOHNkG53mWoBYyIf9AiPl5STuW3qZOUNwmBnBnnSDg8B/ZIuR8Har3M7nDr+EeDM6WYawe+J5FRDpsdx7ZzAMJM1GLTfjZNiE2GDUX0S9Jwo0SoDN+4k1JnwoSUmBhPHl8kUGEAh27/GCecg+GEqvTyjdtfy0dp/jPyWYTPWC3Hn9QRCIPSPgXkmghbGMCIUcP0isNbvo9utniM/Ak8CUisrugzP6wrzys8wcqaNnDkb3Xid50qT968/8XPxHDA4G+/mAxjl2HH3B+Q9LR6vwVq+xLBv+yG9cu5Mh2ZIim+0xGehVPwUVW4Mc0wuTkIW4dvPJkiUNIaIz+mfg9mgu2t9LsKf4g84C1IHqt6DA9h+bXpWEYZChq531ec2Do0Qgae+xWeArSPfyehSOOI5Y5PwEQHtYl/0cZWYN+lyLjC5Lzp0An8qYN4oqdlyR4tX2/D/0YmEt18dk/ckyQznl1nK8+J0e5SZqQNsl58YZc1IPQ0eQZS9S63w9zDEzXGXKJXQuFblNr8onQq8pcQU8VifwiCdAOnoZYSew1y4fKrxTpasUZbr6zpKdT6bSpcji/zcMz+d8yJiZ4wLUoy+AFyNwlB2fMEesLOfCWbNmXp04THzC3YV3wIAW8ZIF1XY8IcIxJJIepYiT2WIJ3AJ5jfUnACVnRWNMYyvfSsPFIRrzsyp05FobrFbhmed72RyOOlJrZ65W3XrqmbhOzhOznCv7vYtO79f8/GsHB2zeHIDPCqpWSJDE3wtM7qnHcc2ki/cv/i5ktl20NGFi/t0mjv53MDIXuMlriMyjNAAPzysjvE+HNRqMF6/Xe+KWf8uSHIYe3ZlQGkJj+D1wx2drcpJ327OT1fUObi3chdkeJuMQ+uS34u8KrdURiHi+JnSvcunB9FpWhqbzP1vi3CxZibgTexDz9gex/Lsc8NyIkjiB0hh8P4RJn0J3TZFZn7X650s6VRwr9pJZMpS5qMRmGOk6ZZyXa6dQIyvx9UyzEesf5lgx1Qc6FRuykyGVtEh/tHf7gnPKASuIVvnx/solT8on5hj+ZfLsyiuPJf2juWFgTJEgebHXCa7GM838gLI17RpXyQU+h76QPlGJx+AWEttjZIY86k4AFfZsyENvRu0XgIL+EtZh3HPm0aFmGJPzyYnOI58EeSsKTuNv1GYdFmEroD8hXj4LV3sCrO2ZK1BB8ozcMjRQnyNIs7ZWt3Fh82/MiGN2amjzegc0GHnM5XA2iPToUIo+AAYh7EGvBDBlo2Gfh8LsfZJIUJEOcrvbILdzCE04t8Spmwi+PawLROuQKh80Vprvi5gNchx0DpSsb3xK9/xxsME5c0SGRL3ds6F/AGUlz2UfzGPT+EqVNdhsNFr0l/Zjtat2jS42RktxdLzvAqXHQLvEbCR/q3rzJ7LkXGZUR/q3r8Ebuhq8Rtvb5DE/NF5bw7omJnaAxBilI4lGjBKhO0386WmXgDjsoV+vsGTuOJeMvYWKd0m5TVm563pob3gu1VZ3Zqku0IQgkkF9OaGAkuuxY33g2CaCjvm0bJnKZsSNaOnvAEvdOlpP2BFZPVVVNAMsPnqmC2YZtsQROIt0qK/TLJeaUmMMVvOAXrBWMSPDRH1PY8g/sB9YMdS9PxrUa370s9A91DV7V5tuj30pJlPrUs4ojbrRGn+hoP10UlrB7GKyCwbeZdVZI8fCio0gprkCteXMzYrPbE/CdPURqvgKFT+nhG2pkBP75zEgB5lCSAsoEQGSaa6wpvscNgx2eUaJ6jXlidx9jw4xrCi8DGRB4E35CpeHTt2D1NNKXI/CA9bGb06or0ytipZqALJfwMefwF+OcCXQqjPVOZKfOTRkDp1rRYtZhT/hN51CjP6tKMmMGBCPqgJxdA+V5DA8EyF1YiD4TdPid+9IwxEezPEbiq7DYp+jDsxP/aiASfdal6YWC/p6ixPENYG1KtkqQbBaIU9s8gRdbukBEqeL2fyvmqJ9nJ3GMHpyRUDAOxPeHvL6cB8x9ExIVJUZqIBNG0tj6pfU1ys9LE/9WKjOhJDMs3cYW//8kQU6b9jVQOD3WGliu1Uc+djXvwfMGUFQZwqei1yigtlTCTM8sI24X2nkT4HPr2phuS79ZtuTcVEtUx3sSkbqZgim+oXXtKEzc9O/REcrPknuvLl4bCu1fLpBLbDnznBBTZEaW9r+KrOHmvDCz1RpzHh0MbiyadmbxZDVoRf3MqZzngUzUWWkmEjhG8X6RqW0NS1BNae5kiG9K9BsTrUtJG0DAbuSOuJASKmUggmRNaL9gOmLLDUxWGkdi2qXriA/QCsARhhMP3kmxM5+atpnaqCsW1hq2Iup3oVp57PuqjF0DIgAGNiDOnfDU4Q45LdMei6LBeuLkiqZXqhfyKXWnr6+59Xzgyty/79f4/nJzMnNCHTeoZu+ksh0a+9LNzrqfEGxq+ZsXdh+fZvMiCaWaUrgr0Q8D9Vtz9khMPdTR+vNQxOgbo9rnQ/exI+IaTMKCcLo0WnJHu8qhwYcQ5AOBRpvXtBBuwIVFN3/4S4dcWJe7afwaV05vOZq67M9rXP1ZKEx+xxGzfQUadY6BcXb22UeNdRFpKCl3r6moj9NuA+z4qlO+7muP1XftKnMvzEoSrV+b8B+HPdN83iL7B+flm8QU3Q9NmogkLExkbB5KnS8X/OaE0y12rLPj8fz6f6NdZ+jVrRtgmZ0V8t6ey+oWbh5LA+oGAfvLofZv30l1Gq7wVPAnakX1sSGbFOh42npDCZvUBCjfFJFknlbp5uSC10jqzcQlEZrcI2684BjwNu8rCw1ab/TLEYiSq/AScUvu6zOAyb92wVmKznXdnRG73eeGOB80WJ5zb34ILzF1t/Vum3S8YB9szzdsF4sc5WguyatH2T4PfDqbvOhDY0CdZ9GZhDuec/ucLNsMyT2UMR7erfjX6k2H2RZUOnh4MhjwYcBTE0y0scJ4uiXZ2O7EUPTVbfZN3lNq2qJN/n1W4Qk0/16Dgb7tJM+HsNX05biKBykH2J/0XwY2haGy/MBtaxhuOZrN2Z/zsJHv0RaSRLwverh33dII2ixg4Drs81U+9lJldVmHFpYhYr+y5WaLkWDYIhxizkEyfs/AROR6s2e1OkCJVKo/ergI70VnvkArQkhbTzHcJWa5lBsBui6yYSlptWr4aAdf6asJA230PjZZ3ulsW26mIoVtff+qenq0f5zHD6JaQvaervrOp5zVHLYs0sMrWqmRp5n5d/Pjig2XRR3iy/wkuePhURtKeX12DNTE0p1aVO8ZyKoOGpZAJ/Nh/ziyJ2R+YPTtjOo+fkida5FR0dQm6CpsEWyk+mrcgOievwfLPzaFONsCcRjY1bN06abBTI/rFyDOsB7XYcgQBq8jGla6gwuLox4lQv2Ne08ksg+rzyB6FAe0irp0bkbR6ZlmKkavQ+ToGPZTBk/LOR1KmV/0mJAKR4GtjTygkDZJNY8ifHrhTNY5652jB73w6Io/VGvbPFNItE6PhV7ostNJKKGEVDnAAAFzXCKJiC4TlOLOKtvAKg8qH3L2hnvs+0TBzZD8ksEGNsP06cFoO85TE99S9LIVw+uBjnfw7+Ml+UfMDdaj28JI1AgRbnGSHTSluEQ0T/bixpMojuEW+XFHZp3Z1UnjJZjzERRa4CFggYvCROMuEljt7uHdzhy1f9oNJvi6Txqrno0Bt5BoVQ5NlOEEPFfjNWbikttrVQGlMAAAA==" alt="𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩"></div>
        <h1 class="cy-brand">𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩</h1>
        <div class="cy-sub">Create Account</div>
        <div class="cy-ref hidden" data-ref-banner></div>
        <div class="lm-field"><input id="signup-name" placeholder="FULL NAME" type="text" autocomplete="name"/></div>
        <div class="lm-field"><input id="signup-gmail" placeholder="EMAIL ADDRESS" type="email" autocomplete="email"/></div>
        <div class="lm-field"><input id="signup-username" placeholder="USER NAME" type="text" autocomplete="username"/></div>
        <div class="lm-field"><input id="signup-pass" placeholder="PASSWORD (MIN 6 CHARS)" type="password" autocomplete="new-password"/></div>
        <button class="lm-btn" id="btn-signup">Register Now</button>
        <div class="cy-or"><span>OR</span></div>
        <button class="cy-ghost px-google" type="button" onclick="pxGoogle()"><svg width="16" height="16" viewBox="0 0 48 48" style="vertical-align:-3px;margin-right:8px"><path fill="#FFC107" d="M43.6 20.1H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.2 8 3l5.7-5.7C34 6.1 29.3 4 24 4 13 4 4 13 4 24s9 20 20 20 20-9 20-20c0-1.3-.1-2.6-.4-3.9z"/><path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.8 1.2 8 3l5.7-5.7C34 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/><path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-8l-6.5 5C9.5 39.6 16.2 44 24 44z"/><path fill="#1976D2" d="M43.6 20.1H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C37 39.2 44 34 44 24c0-1.3-.1-2.6-.4-3.9z"/></svg>CONTINUE WITH GOOGLE</button>
        <button class="cy-ghost" onclick="openLink('howToBuyUrl')"><i class="fas fa-play"></i> HOW TO BUY AND HOW TO USE</button>
        <button class="cy-ghost green" onclick="openLink('donateUrl')">DONATE MONEY FOR ANY HELP ❤️</button>
        <p class="lm-toggle">Already Member? <span id="go-to-login">Login Now</span></p>
        <p class="lm-foot">© 2026 𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩 PANEL SYSTEM</p>
    </div>
</div>

<div id="main-app">
    <nav class="navbar">
        <div class="nav-left">
            <button class="menu-btn" id="menu-toggle"><i class="fas fa-bars"></i></button>
        </div>
        <div class="nav-actions">
            <button class="nav-red" onclick="openLink('howToDepositUrl')"><i class="fab fa-youtube"></i> HOW TO DEPOSIT?</button>
            <button class="nav-pal" onclick="cycleTheme()" aria-label="Theme"><i class="fas fa-palette"></i></button>
        </div>
        <img class="nav-avatar" src="data:image/webp;base64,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" alt="𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩" onclick="switchTab('Profile')">
    </nav>
    <button class="float-tg" onclick="openLink('telegramUrl')" aria-label="Telegram"><i class="fab fa-telegram-plane"></i></button>

    <div class="sidebar-overlay" id="sidebar-overlay"></div>
    
    <div class="sidebar" id="sidebar">
        <div class="sidebar-header-box">
            <div class="sidebar-logo-icon-bg"><img src="data:image/webp;base64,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" alt="𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩"></div>
            <div class="sidebar-header-text">
                <span class="sidebar-header-title">Reseller Panel Is 𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩</span>
                <span class="sidebar-header-subtitle">Premium Services</span>
            </div>
            <button class="sidebar-close" id="sidebar-close"><i class="fas fa-times"></i></button>
        </div>
        
        <div class="sidebar-user-card">
            <div class="sidebar-user-avatar">
                <i class="fas fa-users"></i>
            </div>
            <div class="sidebar-user-info">
                <span class="sidebar-username-txt" id="menu-username-label">Pannelseller</span>
                <span class="sidebar-balance-txt">₹<span id="menu-balance-label">0.00</span></span>
            </div>
        </div>
        
        <div class="sidebar-menu-cat">Main Menu</div>
        
        <div class="sidebar-menu-list">
            <div class="sidebar-item active-menu" id="menu-Dashboard" onclick="switchTab('Dashboard')"><i class="fas fa-home"></i> Dashboard</div>
            <div class="sidebar-item" id="menu-BuyKeys" onclick="switchTab('BuyKeys')"><i class="fas fa-key"></i> Buy Keys</div>
            <div class="sidebar-item" id="menu-Catalog" onclick="switchTab('Catalog')"><i class="fas fa-table-list"></i> Products List (PID)</div>
            <div class="sidebar-item" id="menu-Premium" onclick="switchTab('Premium')"><i class="fas fa-crown"></i> Premium Plans</div>
            <div class="sidebar-item" id="menu-ApiAccess" onclick="switchTab('ApiAccess')"><i class="fas fa-code"></i> API / Reseller Access</div>
            <div class="sidebar-item" id="menu-TelegramInfo" onclick="switchTab('TelegramInfo')"><i class="fab fa-telegram"></i> Telegram</div>
            <div class="sidebar-item" id="menu-AddFunds" onclick="switchTab('AddFunds')"><i class="fas fa-indian-rupee-sign"></i> Deposit</div>
            <div class="sidebar-item" id="menu-MyKeys" onclick="switchTab('MyKeys')"><i class="fas fa-history"></i> Key History</div>
            <div class="sidebar-item" id="menu-History" onclick="switchTab('History')"><i class="fas fa-chart-bar"></i> Statistics</div>
            <div class="sidebar-item" id="menu-MyResellers" onclick="switchTab('MyResellers')"><i class="fas fa-users"></i> My Resellers</div>
            <div class="sidebar-item" id="menu-Support" onclick="switchTab('Support')"><i class="fas fa-headset"></i> Support Hub</div>
            <div class="sidebar-item" id="menu-Refer" onclick="switchTab('Refer')"><i class="fas fa-gift"></i> Refer And Earn Money</div>
            <div class="sidebar-label">QUICK LINKS</div>
            <div class="sidebar-item" onclick="openLink('donateUrl')"><i class="fas fa-globe" style="color:#1fcb7a;"></i> DONATE MONEY FOR ANY HELP ❤️</div>
            <div class="sidebar-label">SETTINGS</div>
            <div class="sidebar-item" id="menu-Profile" onclick="switchTab('Profile')"><i class="fas fa-user-shield"></i> Api And Password</div>
            
            <div class="sidebar-logout-container">
                <div class="sidebar-item logout-btn" id="btn-logout"><i class="fas fa-sign-out-alt"></i> Logout</div>
            </div>
        </div>
    </div>
    <div class="container">
        
        <div class="tab-view-section" id="view-Dashboard">
            
            <div class="wc-card">
                <img class="wc-av" id="wc-av" alt="">
                <div class="wc-txt"><div class="wc-hi">Welcome back,</div><div class="wc-name" id="wc-name">USER</div></div>
                <span class="wc-role" id="wc-role">USER</span>
            </div>

            <div class="ann" id="ann-bar" style="display:none;"><span id="ann-text"></span></div>

            <div class="main-balance-box" id="main-balance-card">
                <i class="fas fa-wallet wallet-icon-corner"></i>
                <span class="main-balance-label">Your Current Balance</span>
                <span class="main-balance-val">₹<span id="reseller-balance">0.00</span></span>
            </div>

            <button class="lnk-btn" onclick="openLink('howToBuyUrl')"><i class="fas fa-play"></i> HOW TO BUY AND HOW TO USE</button>
            <div class="safe-bar"><span><i class="fas fa-shield-halved" style="color:#4aa3ff;"></i> <span id="sf-text">Keep 10+ balance for account safety.</span></span>
                <span class="lang-sw"><button id="lang-en" class="on" onclick="setLang('en')">EN</button> <button id="lang-hi" onclick="setLang('hi')">HI</button></span></div>

            <div id="become-reseller-card" style="display:none;margin:16px 0;padding:22px 20px;border-radius:20px;background:linear-gradient(180deg,#0b0d14,#0a0c12);border:2px solid #1fcb7a;box-shadow:0 0 20px rgba(31,203,122,.35),inset 0 0 18px rgba(31,203,122,.08);text-align:left;">
                <div style="display:flex;align-items:center;gap:12px;margin-bottom:12px;">
                    <i class="fas fa-crown" style="color:#f5b73b;font-size:22px;"></i>
                    <span style="color:#1fcb7a;font-weight:800;font-size:18px;letter-spacing:.5px;">BECOME A PRO RESELLER</span>
                </div>
                <p style="color:#c9ccd6;font-size:15px;line-height:1.7;margin:0 0 16px;">Deposit/maintain at least <b style="color:#12e08f;font-size:24px;">₹<span id="rs-min-amt">10.00</span></b> in your wallet to unlock Pro Reseller USD pricing And Your Price Some Low Automatic.</p>
                <button id="btn-upgrade-reseller" onclick="upgradeToReseller()" style="border:none;cursor:pointer;padding:13px 26px;border-radius:12px;background:linear-gradient(90deg,#1fcb7a,#06efe6);color:#04141a;font-weight:800;font-size:16px;letter-spacing:.5px;text-transform:uppercase;">&#8599;&nbsp; Upgrade Now</button>
            </div>

            <div class="stats-grid">
                <div class="stat-mini-card clickable-card" id="today-sales-card" onclick="handleCardClick(this)">
                    <span class="stat-huge-num" id="count-today-sales">0</span>
                    <span class="stat-label-text">Today Sales</span>
                    <div class="stat-sub-row">
                        <span class="sub-pill pill-green" id="today-sales-r">R: 0</span>
                        <span class="sub-pill pill-pink" id="today-sales-me">Me: 0</span>
                    </div>
                </div>
                
                <div class="stat-mini-card clickable-card" id="month-sales-card" onclick="handleCardClick(this)">
                    <span class="stat-huge-num" id="count-month-sales">0</span>
                    <span class="stat-label-text">Month Sell</span>
                    <div class="stat-sub-row">
                        <span class="sub-pill pill-green" id="month-sales-r">R: 0</span>
                        <span class="sub-pill pill-pink" id="month-sales-me">Me: 0</span>
                    </div>
                </div>

                <div class="stat-mini-card"><span class="stat-huge-num" id="count-my-users">0</span><span class="stat-label-text">My Users</span></div>
                <div class="stat-mini-card"><span class="stat-huge-num" id="count-my-resellers">0</span><span class="stat-label-text">My Resellers</span></div>

                <div class="stat-wide-card clickable-card" id="total-resellers-card" onclick="handleCardClick(this)">
                    <div class="stat-wide-left">
                        <span class="stat-label-text">I'm Reseller</span>
                    </div>
                    <i class="fas fa-users wide-icon-right"></i>
                </div>
            </div>

            <div class="nb-card">
                <div class="nb-t" style="font-size:20px;">RESELLERS ALL UPDATE CHECK</div>
                <div style="color:#9aa0b5;margin-bottom:10px;">New Update Group Join</div>
                <button class="nb-btn" style="width:100%;color:#7cc4ff;border-color:#2b7cff;" onclick="openLink('joinUrl')">JOIN NOW</button>
            </div>

            <div class="nb-card g" id="free-ref-card">
                <div class="nb-t" style="color:#1fcb7a;"><i class="fas fa-gift"></i> FREE RESELLER VIA REFERRAL</div>
                <div class="nb-row"><span class="nb-pill"><span id="fr-done">0</span> / <span id="fr-target">30</span> Done</span><span class="nb-pill2"><i class="fas fa-percent"></i> <span class="fr-pct">1</span>% Lifetime Reward</span></div>
                <div style="color:#c9ccd6;font-size:14px;">Refer <span class="fr-t2">30</span> users for Free Reseller + Get <b><span class="fr-pct">1</span>% commission</b> on every key purchase!</div>
                <div class="nb-bar"><div id="fr-bar"></div></div>
                <button class="nb-btn" onclick="switchTab('MyResellers')"><i class="fas fa-users"></i> VIEW REFERRALS</button>
                <button class="nb-btn fill" onclick="copyRefLink()"><i class="fas fa-copy"></i> COPY LINK</button>
            </div>

            <div id="reseller-only-cards" style="display:none;">
                <div class="nb-card y">
                    <div class="nb-t" style="color:#f5b73b;"><i class="fas fa-gift"></i> RESELLER AFFILIATE COMMISSIONS</div>
                    <div class="nb-row"><span class="nb-pill2"><i class="fas fa-percent"></i> <span class="fr-pct">1</span>% Instant Commission</span></div>
                    <div style="color:#c9ccd6;font-size:14px;margin-bottom:10px;">Share your partner invite link. When users or downline purchase keys, you receive <b><span class="fr-pct">1</span>% automatic commission</b> credited to your account!</div>
                    <button class="nb-btn" onclick="switchTab('MyResellers')"><i class="fas fa-users"></i> VIEW REWARDS</button>
                    <button class="nb-btn fill" onclick="copyRefLink()"><i class="fas fa-copy"></i> COPY LINK</button>
                </div>
                <div class="nb-card" style="border-color:#06efe6;box-shadow:0 0 16px rgba(6,239,230,.25);">
                    <div class="nb-t" style="color:#06efe6;"><i class="fas fa-crown"></i> CREATE &amp; UPGRADE SUB-RESELLERS</div>
                    <div style="color:#c9ccd6;font-size:14px;margin-bottom:10px;">Promote your network users to Reseller role. User requires ₹<span class="rs-min-t">10.00</span> wallet balance to qualify for upgrade!</div>
                    <button class="nb-btn fill" onclick="switchTab('MyResellers')"><i class="fas fa-user-plus"></i> MANAGE &amp; UPGRADE</button>
                </div>
            </div>

            <div class="leaderboard-section-title">
                >> Top 5 Resellers Leaderboard
            </div>
            
            <div class="leaderboard-table-wrapper">
                <div class="lead-row-header">
                    <span>Rank</span>
                    <span>Username</span>
                    <span>Role</span>
                    <span style="text-align: right;">Keys</span>
                </div>
                <div id="leaderboard-target-rows">
                    <div class="empty-state">Loading Leaderboard rankings...</div>
                </div>
            </div>

            <div class="quick-panels-section">
                <div class="leaderboard-section-title">
                    >> Quick Network Access Panels
                </div>
                <div class="quick-panels-grid">
                    <div class="quick-card" style="--c:#06efe6;--cg:rgba(6,239,230,.35);" onclick="switchTab('AddFunds')">
                        <i class="fas fa-wallet"></i>
                        <span>DEPOSIT</span>
                    </div>
                    <div class="quick-card" style="--c:#ff3d81;--cg:rgba(255,61,129,.35);" onclick="switchTab('BuyKeys')">
                        <i class="fas fa-cart-shopping"></i>
                        <span>BUY KEYS</span>
                    </div>
                    <div class="quick-card" style="--c:#ff8a1f;--cg:rgba(255,138,31,.35);" onclick="switchTab('MyKeys')">
                        <i class="fas fa-key"></i>
                        <span>MY KEYS</span>
                    </div>
                    <div class="quick-card" style="--c:#1fcb7a;--cg:rgba(31,203,122,.35);" onclick="switchTab('History')">
                        <i class="fas fa-clock-rotate-left"></i>
                        <span>HISTORY</span>
                    </div>
                    <div class="quick-card" style="--c:#f5b73b;--cg:rgba(245,183,59,.35);" onclick="switchTab('Refer')">
                        <i class="fas fa-gift"></i>
                        <span>REFERRAL</span>
                    </div>
                    <div class="quick-card" style="--c:#4aa3ff;--cg:rgba(74,163,255,.35);" onclick="switchTab('Profile')">
                        <i class="fas fa-circle-user"></i>
                        <span>PROFILE</span>
                    </div>
                </div>
            </div>

        </div>

        <div class="tab-view-section hidden" id="view-MyResellers">
            <div class="panel-heading">My Resellers</div>
            <div class="generator-card glass" style="margin-bottom:14px;">
                <span class="field-label">Aapke users: <b id="mr-users">0</b> | Resellers: <b id="mr-res">0</b></span>
                <p style="color:var(--text-muted);font-size:13px;margin-top:6px;">Aapke link se jude user ko Reseller banane ke liye uske wallet me kam se kam ₹<span id="mr-min">10</span> hona chahiye. Paise katte nahi.</p>
            </div>
            <div id="mr-list"></div>
        </div>

        <div class="tab-view-section hidden" id="view-Support">
            <div class="panel-heading">Support Ticket</div>
            <div class="generator-card glass" style="margin-bottom:14px;">
                <div class="input-group"><input type="text" id="tk-subject" placeholder="Subject" maxlength="80"></div>
                <div class="input-group"><textarea id="tk-msg" rows="4" placeholder="Apni problem likho" maxlength="800" style="width:100%;"></textarea></div>
                <button class="btn-main" onclick="sendTicket()"><i class="fas fa-paper-plane"></i> SEND TICKET</button>
            </div>
            <div id="tk-list"></div>
        </div>

        <div class="tab-view-section hidden" id="view-Refer">
            <div class="panel-heading">Refer And Earn Money</div>
            <div class="generator-card glass">
                <span class="field-label"><i class="fas fa-percent"></i> Har key par <b id="rf-pct">1</b>% instant commission</span>
                <p style="color:var(--text-muted);font-size:13px;margin:8px 0;">Ye link share karo. Jo bhi is link se register karke key khareedega, uska commission aapke wallet me aayega.</p>
                <div class="input-group"><input type="text" id="rf-link" readonly></div>
                <button class="btn-main" onclick="copyRefLink()"><i class="fas fa-copy"></i> COPY LINK</button>
            </div>
        </div>

        <div class="tab-view-section hidden" id="view-Profile">
            <div class="panel-heading">Api And Password</div>
            <div class="generator-card glass" style="margin-bottom:14px;">
                <span class="field-label"><i class="fas fa-lock"></i> Password Badlo</span>
                <div class="input-group"><input type="password" id="pw-old" placeholder="Current Password" autocomplete="current-password"></div>
                <div class="input-group"><input type="password" id="pw-new" placeholder="New Password (min 6)" autocomplete="new-password"></div>
                <div class="input-group"><input type="password" id="pw-new2" placeholder="Confirm Password" autocomplete="new-password"></div>
                <button class="btn-main" onclick="changePassword()"><i class="fas fa-key"></i> UPDATE PASSWORD</button>
            </div>
            
            <div class="generator-card glass" style="margin-bottom: 20px; gap: 12px;">
                <div class="input-group" style="margin-bottom: 5px;">
                    <span class="field-label" style="margin-bottom: 5px; display: block;">Username</span>
                    <input id="profile-username" type="text" readonly style="opacity: 0.8; cursor: not-allowed; background: rgba(0,0,0,0.2);"/>
                </div>
                <div class="input-group" style="margin-bottom: 5px;">
                    <span class="field-label" style="margin-bottom: 5px; display: block;">Role Access</span>
                    <input id="profile-role" type="text" readonly style="opacity: 0.8; cursor: not-allowed; background: rgba(0,0,0,0.2); font-weight: 700; color: var(--neon-cyan);"/>
                </div>
                <div class="input-group" style="margin-bottom: 0;">
                    <span class="field-label" style="margin-bottom: 5px; display: block;">Current Balance</span>
                    <input id="profile-balance" type="text" readonly style="opacity: 0.8; cursor: not-allowed; background: rgba(0,0,0,0.2); font-weight: 700; color: var(--success);"/>
                </div>
            </div>

            <div class="leaderboard-section-title">>> Security & Privacy</div>
            
            <div class="generator-card glass" style="gap: 15px;">
                <div class="input-group" style="margin-bottom: 0;">
                    <span class="field-label" style="margin-bottom: 5px; display: block;">Current Password</span>
                    <input id="security-curr-pass" placeholder="••••••••" type="password"/>
                </div>
                
                <div class="input-group" style="margin-bottom: 0;">
                    <span class="field-label" style="margin-bottom: 5px; display: block;">New Password</span>
                    <input id="security-new-pass" placeholder="••••••••" type="password"/>
                </div>

                <div class="input-group" style="margin-bottom: 0;">
                    <span class="field-label" style="margin-bottom: 5px; display: block;">Confirm Password</span>
                    <input id="security-conf-pass" placeholder="••••••••" type="password"/>
                </div>

                <button class="btn" id="btn-update-security" style="background: var(--neon-cyan); color: #000; font-weight: 800; margin-top: 5px;">
                    UPDATE ACCOUNT SECURITY
                </button>
            </div>
        </div>

                <div class="tab-view-section hidden" id="view-Catalog"><div class="px-wrap" id="px-catalog"></div></div>
        <div class="tab-view-section hidden" id="view-Premium"><div class="px-wrap" id="px-premium"></div></div>
        <div class="tab-view-section hidden" id="view-ApiAccess"><div class="px-wrap" id="px-api"></div></div>
        <div class="tab-view-section hidden" id="view-TelegramInfo"><div class="px-wrap" id="px-tg"></div></div>
        <div class="tab-view-section hidden" id="view-BuyKeys">
            <button class="lnk-btn lnk-green" onclick="openLink('donateUrl')"><i class="fas fa-globe"></i> DONATE MONEY FOR ANY HELP ❤️</button>
            <div class="bk-balbar"><span>AVAILABLE BALANCE:</span><b>₹<span id="bk-bal">0.00</span></b></div>
            <div class="bk-sec">&gt;&gt; SEARCH PRODUCT</div>
            <div class="bk-search"><i class="fas fa-search"></i><input type="text" id="bk-search" placeholder="Type product or item name to search..." oninput="bkSearchInput(this.value)"/></div>
            <div class="bk-sec">&gt;&gt; FILTER DASHBOARD</div>
            <div class="bk-fbox">
                <div class="field-label">GAMES FILTER</div>
                <div class="bk-chips" id="bk-games"></div>
                <div class="field-label">DEVICE FILTER</div>
                <div class="bk-chips">
                    <button class="bk-chip active" data-tag="ALL" onclick="bkSetFilter(this.dataset.tag)">ALL SYSTEMS</button>
                    <button class="bk-chip" data-tag="ANDROID" onclick="bkSetFilter(this.dataset.tag)">ANDROID</button>
                    <button class="bk-chip" data-tag="ANDROID NON ROOT" onclick="bkSetFilter(this.dataset.tag)">ANDROID NON ROOT</button>
                    <button class="bk-chip" data-tag="PC" onclick="bkSetFilter(this.dataset.tag)">PC</button>
                    <button class="bk-chip" data-tag="IOS" onclick="bkSetFilter(this.dataset.tag)">IOS IPHONE</button>
                </div>
            </div>
            <div class="bk-sec">&gt;&gt; MARKETPLACE / USER STOCK</div>
            <div class="bk-grid" id="bk-grid"></div>

            <div class="bk-modal-overlay hidden" id="bk-modal">
                <div class="bk-modal">
                    <div class="bk-modal-head"><span id="bk-modal-title"></span><button class="bk-x" onclick="bkCloseBuy()">&times;</button></div>
                    <span class="field-label">Select Duration</span>
                    <div class="bk-plans" id="bk-modal-plans"></div>
                    <span class="field-label">Quantity</span>
                    <div class="quantity-wrapper">
                        <button class="qty-btn" onclick="bkQtyChange(-1)">-</button>
                        <div class="qty-input" id="bk-qty" style="display:flex;align-items:center;justify-content:center;">1</div>
                        <button class="qty-btn" onclick="bkQtyChange(1)">+</button>
                    </div>
                    <div class="bk-total"><span>Total</span><b id="bk-modal-total">₹0.00</b></div>
                    <button class="btn btn-generate" id="bk-confirm" onclick="bkConfirmBuy()">BUY KEYS</button>
                </div>
            </div>
        </div>

        <div class="tab-view-section hidden" id="view-AddFunds">
            <div class="panel-heading">Deposit</div>
            <div class="nb-card" style="border-color:#2b7cff;text-align:center;"><div style="font-size:12px;color:#9aa0b5;">CURRENT BALANCE</div><div style="font-size:24px;font-weight:800;">₹<span id="dp-bal">0.00</span></div></div>
            <div class="nb-card g" style="text-align:center;"><div style="font-size:12px;color:#9aa0b5;">TODAY DEPOSIT</div><div style="font-size:24px;font-weight:800;">₹<span id="dp-today">0.00</span></div></div>
            <div class="dp-tabs">
                <button class="on" id="dpb-upi" onclick="dpTab('upi')">INSTANT UPI</button>
                <button id="dpb-binance" onclick="dpTab('binance')">BINANCE / USDT</button>
                <button id="dpb-bkash" onclick="dpTab('bkash')">BKASH / NAGAD</button>
                <button class="red" onclick="switchTab('Support')">PAYMENT ISSUE SUPPORT</button>
            </div>
            <div id="dp-binance" class="nb-card" style="display:none;"><div class="nb-t">Binance / USDT</div><div id="dp-binance-txt" style="white-space:pre-wrap;color:#c9ccd6;"></div></div>
            <div id="dp-bkash" class="nb-card" style="display:none;"><div class="nb-t">Bkash / Nagad</div><div id="dp-bkash-txt" style="white-space:pre-wrap;color:#c9ccd6;"></div></div>
            <div id="dp-upi">

            <div class="ap-card" id="auto-pay-box" style="display:none;">
                <div class="ap-title"><i class="fas fa-wallet"></i> Add Balance</div>
                <div class="ap-sub">Add funds to your account for faster checkout</div>

                <button type="button" class="nav-red" style="width:100%;padding:12px;margin:0 0 10px;font-size:14px;" onclick="openLink('howToDepositUrl')"><i class="fab fa-youtube"></i> HOW TO DEPOSIT?</button>
                <div class="ap-balance"><small>CURRENT BALANCE</small><b>₹<span id="ap-current-balance">0.00</span></b></div>

                <div class="ap-label"><span>₹</span> Amount (INR)</div>
                <input class="ap-input" id="ap-amount" type="number" inputmode="decimal" placeholder="Enter amount" min="1" step="0.01"/>

                <div class="ap-label"><i class="fas fa-mobile-alt"></i> Mobile Number</div>
                <input class="ap-input" id="ap-phone" type="tel" inputmode="numeric" maxlength="10" placeholder="Mobile Number (optional)"/>

                <div class="ap-chips">
                    <button class="ap-chip" type="button" onclick="apSetAmount(100)">₹100</button>
                    <button class="ap-chip" type="button" onclick="apSetAmount(200)">₹200</button>
                    <button class="ap-chip" type="button" onclick="apSetAmount(500)">₹500</button>
                    <button class="ap-chip" type="button" onclick="apSetAmount(1000)">₹1000</button>
                </div>

                <div class="ap-label"><i class="far fa-credit-card"></i> Payment Method</div>
                <div id="ap-method-list" class="ap-methods"></div>

                <button class="ap-btn" id="ap-pay-btn" type="button" onclick="apStartPayment()"><i class="fas fa-plus-circle"></i> Add Balance</button>

                <div class="ap-limit"><i class="fas fa-info-circle"></i> Min: ₹<span id="ap-min-txt">1.00</span> | Max: ₹<span id="ap-max-txt">50,000.00</span></div>
            </div>

            <div id="manual-pay-box">
            <div class="generator-card glass deposit-container" style="text-align:center;">
                <span class="field-label"><i class="fas fa-info-circle"></i> Payment abhi available nahi hai</span>
                <p style="color:var(--text-muted);font-size:13px;margin-top:8px;">Abhi koi payment gateway ON nahi hai. Neeche Binance / Bkash ya Support se admin se contact karo.</p>
            </div>
            </div>
            </div>
        </div>

        <div class="tab-view-section hidden" id="view-MyKeys">
            <div class="panel-heading"><i class="fas fa-history"></i> MY PURCHASED KEYS HISTORY</div>
            <div class="mk-tools">
                <input type="text" id="mk-search" placeholder="Global Search Keys/Products" oninput="mkSearchInput(this.value)">
                <button class="nb-btn" onclick="mkReset()">Reset</button>
                <button class="nb-btn fill" onclick="switchTab('BuyKeys')">BUY MORE</button>
            </div>
            <div class="list-container" id="my-keys-list-target">
                <div class="empty-state glass">No inventory keys generated yet.</div>
            </div>
        </div>

        <div class="tab-view-section hidden" id="view-History">
            <div class="panel-heading">Reseller Statistics Log</div>
            <div class="list-container" id="history-list-target">
                <div class="empty-state glass">No generated stats data records found.</div>
            </div>
        </div>

        <div class="secure-badge glass">
            <i class="fas fa-check-circle"></i> 𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩 RESELLER Secure Interface
        </div>
        <div class="footer-text">© 2026 Encrypted Key Distribution</div>

    </div>
</div>

<div class="ap-overlay hidden" id="ap-overlay"><div class="ap-modal" id="ap-modal"></div></div>

<script type="module">
        import { initializeApp } from "https://www.gstatic.com/firebasejs/10.8.0/firebase-app.js";
        import { getAuth, GoogleAuthProvider, signInWithPopup } from "https://www.gstatic.com/firebasejs/10.8.0/firebase-auth.js";
        import { getDatabase, ref, set, onValue, update, push, get, remove, runTransaction } from "https://www.gstatic.com/firebasejs/10.8.0/firebase-database.js";

        const firebaseConfig = {
  apiKey: "AIzaSyCCiwJemUXx2TJ26xNqQ_eAeFNg0CyIlHI",
  authDomain: "project-otp-b33ec.firebaseapp.com",
  databaseURL: "https://project-otp-b33ec-default-rtdb.europe-west1.firebasedatabase.app",
  projectId: "project-otp-b33ec",
  storageBucket: "project-otp-b33ec.firebasestorage.app",
  messagingSenderId: "855274281089",
  appId: "1:855274281089:web:634767ea41d54412dd5580",
  measurementId: "G-LMB8W05JDC"
};

        const app = initializeApp(firebaseConfig);
        const db = getDatabase(app);

        let userData = { balance: 0.00, username: "", role: "User" };
        let currentUserId = null;
        const _rp = (new URLSearchParams(location.search).get('ref') || '').replace(/[^A-Za-z0-9_\\-]/g, '');
        if (_rp) localStorage.setItem('panel_ref', _rp);
        let liveDatabaseStore = {};
        let liveStock = {};
        let siteMaint = {};
        let productMaint = {};

        /* ===== MODULE STATE (all \`let\`/\`const\` state lives HERE, above every function that can use it).
           Previously these were declared 700+ lines further down; any Firebase callback or error that ran before that
           line threw "Cannot access 'bkSearch' / 'bkCurrent' / 'escH' before initialization". ===== */
        let storeMetaCache = {};
        let bkCurrent = null, bkPlanIdx = 0, bkQty = 1;
        let bkFilter = 'ALL', bkSearch = '', bkGame = 'ALL';
        let allUsers = {}, allTickets = {};
        let siteLinks = {}, mkSearch = '', frDone = false, lang = 'en';
        try { lang = localStorage.getItem('panel_lang') || 'en'; } catch (e) {}
        let rsCfg = { enabled:false, minBalance:10, commissionPct:1 };
        let supCfg = { enabled:false, apiKey:'', masterKey:'' };
        const SUPPLIER_URL = 'https://bantibhaiya.to/api/reseller_v1.php';
        let bkPlansOpen = {};
        let pxBrand = {}, pxAnns = {}, pxGws = {}, pxSups = {}, pxMaps = {}, pxApiCfg = {}, pxTg = {}, pxMyApi = null;
        const pxCat = { q: '', cat: 'ALL', st: 'ALL' };
        let pxKeyShown = false;
        let pxSlide = 0, pxSlideT = null;
        let apLegacy = null, apPick = '', dpMeth = {};
        let pxAttached = '';
        let pxPay = {};
        let v3Sort = 'default', v3Find = '', v3RF = 'all';
        function escH(t) { return String(t ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
        function pxE(t) { return escH(t); }
        function pxUrl(u) { u = String(u || '').trim(); return /^https?:\\/\\//i.test(u) ? u : ''; }
        function pxMoney(n) { return '₹' + (Number(n) || 0).toLocaleString('en-IN', { maximumFractionDigits: 2 }); }
        function bkSupPid(k) { return supCfg.enabled ? String((storeMetaCache[k] || {}).supplierPid || '') : ''; }
        let __bootReady = false;   // set true as the very last statement of this module

        function applySiteMaint() {
            const o = document.getElementById('maint-overlay');
            if (!o) return;
            const on = !!siteMaint.enabled;
            o.style.display = on ? 'flex' : 'none';
            document.body.style.overflow = on ? 'hidden' : '';
            const m = document.getElementById('maint-msg');
            if (m) m.innerText = siteMaint.message || 'Hum kuch improvements kar rahe hain. Thodi der baad wapas aayein.';
        }

        const TELEGRAM_BOT_TOKEN = "7052994435:AAH_QxN4Xm-g3XvXg74Xb62g2P2w1l_xXXX"; 
        const TELEGRAM_CHAT_ID = "-8071055850"; 
        const TELEGRAM_CHANNEL_LINK = "https://t.me/+DFB4Q_8j4ew1OTdl";

        const loader = document.getElementById('loader');
        const authScreen = document.getElementById('auth-screen');
        const mainApp = document.getElementById('main-app');

        setTimeout(() => {   // module poora evaluate hone ke baad boot (pehle yahi 'load' event tha)
            if (!__bootReady) {   // module ka koi statement throw hua -> asli error console me hai; cascade (TDZ) errors nahi aayenge
                loader.classList.add('hidden');
                console.error('[𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩] Page script poori tarah load nahi hui - upar wala pehla error asli problem hai.');
                try { showToast('Page script load nahi hui. Reload karo; problem rahe to admin ko console error bhejo.', 'error'); } catch (e) {}
                return;
            }
            let savedUid = null; try { savedUid = localStorage.getItem('panel_uid'); } catch (e) {}
            if(savedUid) {
                try { initUserSession(savedUid); } catch (e) { console.error('[𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩] initUserSession failed:', e); loader.classList.add('hidden'); showToast('Session start nahi hua: ' + (e && e.message), 'error'); }
            } else {
                loader.classList.add('hidden');
            }
        });

        window.handleCardClick = (element) => {
            document.querySelectorAll('.clickable-card').forEach(card => {
                if (card !== element) card.classList.remove('clicked-active');
            });
            element.classList.toggle('clicked-active');
        };

        window.showToast = (msg, type = 'success') => {
            const container = document.getElementById('toast-container');
            const toast = document.createElement('div');
            toast.className = \`toast \${type}\`;
            toast.innerHTML = \`<i class="fas \${type === 'error' ? 'fa-exclamation-circle' : 'fa-check-circle'}"></i> \${msg}\`;
            container.appendChild(toast);
            setTimeout(() => { toast.remove(); }, 3000);
        };

        window.switchTab = (tabName) => {
            document.querySelectorAll('.tab-view-section').forEach(view => view.classList.add('hidden'));
            document.querySelectorAll('.sidebar-item').forEach(item => item.classList.remove('active-menu'));
            
            const targetView = document.getElementById(\`view-\${tabName}\`);
            if(targetView) targetView.classList.remove('hidden');

            const targetMenu = document.getElementById(\`menu-\${tabName}\`);
            if(targetMenu) targetMenu.classList.add('active-menu');

            if(sidebar.classList.contains('active')) toggleSidebar();
        };

        const menuToggle = document.getElementById('menu-toggle');
        const sidebarClose = document.getElementById('sidebar-close');
        const sidebar = document.getElementById('sidebar');
        const overlay = document.getElementById('sidebar-overlay');

        function toggleSidebar() {
            sidebar.classList.toggle('active');
            overlay.classList.toggle('active');
        }
        menuToggle.onclick = toggleSidebar;
        sidebarClose.onclick = toggleSidebar;
        overlay.onclick = toggleSidebar;

        function executeClipboardCopy(text) {
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(text).then(() => {
                    showToast("Copied successfully!");
                }).catch(() => {
                    fallbackCopy(text);
                });
            } else {
                fallbackCopy(text);
            }
        }

        function fallbackCopy(text) {
            const el = document.createElement('textarea');
            el.value = text;
            el.style.position = 'fixed';
            el.style.opacity = '0';
            document.body.appendChild(el);
            el.select();
            try {
                document.execCommand('copy');
                showToast("Copied successfully!");
            } catch (err) {
                showToast("Failed to copy", "error");
            }
            document.body.removeChild(el);
        }


        /* ===== CYAN AUTH BACKGROUND + REFERRAL BANNER ===== */
        (function(){
            const cv=document.getElementById('auth-canvas'); if(!cv) return;
            const c=cv.getContext('2d'), scr=document.getElementById('auth-screen'); let W,H,P=[];
            function size(){W=cv.width=scr.clientWidth;H=cv.height=scr.clientHeight;}
            size(); addEventListener('resize',size);
            for(let i=0;i<9;i++)P.push({x:Math.random()*innerWidth,y:Math.random()*innerHeight,r:14+Math.random()*16,vx:(Math.random()-.5)*.7,vy:(Math.random()-.5)*.7});
            (function loop(){
                if(scr.offsetParent!==null){
                    c.clearRect(0,0,W,H);
                    P.forEach(p=>{p.x+=p.vx;p.y+=p.vy;if(p.x<-20||p.x>W+20)p.vx*=-1;if(p.y<-20||p.y>H+20)p.vy*=-1;});
                    for(let i=0;i<P.length;i++)for(let j=i+1;j<P.length;j++){
                        const d=Math.hypot(P[i].x-P[j].x,P[i].y-P[j].y);
                        if(d<240){c.strokeStyle='rgba(0,229,255,'+(.25*(1-d/240))+')';c.beginPath();c.moveTo(P[i].x,P[i].y);c.lineTo(P[j].x,P[j].y);c.stroke();}
                    }
                    P.forEach(p=>{c.fillStyle='#00e5ff';c.shadowColor='#00e5ff';c.shadowBlur=14;c.beginPath();c.arc(p.x,p.y,p.r,0,7);c.fill();});
                    c.shadowBlur=0;
                }
                requestAnimationFrame(loop);
            })();
        })();

        (async function showReferrer(){
            const rid = localStorage.getItem('panel_ref'); if(!rid) return;
            try{
                const snap = await get(ref(db, \`users/\${rid}\`));
                if(!snap.exists()) return;
                const u = snap.val();
                const nm = (u.username||'').replace(/[<>&"']/g,'');
                document.querySelectorAll('[data-ref-banner]').forEach(el=>{
                    el.innerHTML = '🎁 You were invited by <b>@'+nm+'</b>';
                    el.classList.remove('hidden');
                });
                if(new URLSearchParams(location.search).get('ref')){
                    document.getElementById('login-box').classList.add('hidden');
                    document.getElementById('signup-box').classList.remove('hidden');
                }
            }catch(e){}
        })();
        document.getElementById('go-to-signup').onclick = () => {
            document.getElementById('login-box').classList.add('hidden');
            document.getElementById('signup-box').classList.remove('hidden');
        };
        document.getElementById('go-to-login').onclick = () => {
            document.getElementById('signup-box').classList.add('hidden');
            document.getElementById('login-box').classList.remove('hidden');
        };

        ['login-username', 'login-pass'].forEach(id => document.getElementById(id).addEventListener('keydown', e => { if (e.key === 'Enter') document.getElementById('btn-login').click(); }));
        ['signup-name', 'signup-gmail', 'signup-username', 'signup-pass'].forEach(id => document.getElementById(id).addEventListener('keydown', e => { if (e.key === 'Enter') document.getElementById('btn-signup').click(); }));

        function initUserSession(uid) {
            currentUserId = uid;
            authScreen.classList.add('hidden');
            mainApp.style.display = 'block';
            syncUserDataLogs(uid);
            setupLiveStoreListener();
            initLeaderboardSync();
            syncSalesAndCounters();
            syncAutoPaymentSettings();
            loader.classList.add('hidden');
        }

        /* =====================================================
           AUTO PAYMENT (UPI QR) - ALL gateway calls and wallet credit happen on the SERVER (/api/pay/*)
           The browser never sees an API key and can never mark a payment as paid.
           ===================================================== */
        const AP_LS = 'ap_pending_order';
        const API_BASE = ((document.querySelector('meta[name="api-base"]') || {}).content || '').replace(/\\/$/, '');
        let apCfg = { enabled:false, min:1, max:50000 };
        let apResumed = false, apTimerInt = null, apBusy = false, apWatchId = 0;
        const apInIframe = (window.top !== window.self);

        const apMoney = (n) => Number(n || 0).toLocaleString('en-IN', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
        const apGetPending = () => { try { return JSON.parse(localStorage.getItem(AP_LS) || 'null'); } catch(e) { return null; } };
        const apSavePending = (p) => { try { localStorage.setItem(AP_LS, JSON.stringify(p)); } catch(e) {} };
        const apClearPending = () => { try { localStorage.removeItem(AP_LS); } catch(e) {} };
        const apSleep = (ms) => new Promise(r => setTimeout(r, ms));
        const apEsc = (t) => escH(t);
        const gwHttps = (u) => String(u || '').replace(/^http:\\/\\//i, 'https://');

        function syncAutoPaymentSettings() {
            apPaintCfg(); if (apCfg.enabled) apResume();
        }

        // One call to our own backend. Real server errors are shown to the user, never swallowed.
        async function apApi(path, body) {
            let r, j;
            try { r = await fetch(API_BASE + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), cache: 'no-store' }); }
            catch (e) { throw new Error('Payment server se connect nahi ho paya. Internet check karo.'); }
            try { j = await r.json(); } catch (e) { throw new Error('Payment server nahi mila (HTTP ' + r.status + '). Site Render "Web Service" par deploy honi chahiye (Static Site par payment API nahi chalti).'); }
            if (!j || j.ok !== true) { const er = new Error((j && j.error && j.error.message) || ('Payment request fail (HTTP ' + r.status + ')')); er.code = j && j.error && j.error.code; throw er; }
            return j.data;
        }

        window.apSetAmount = (v) => {
            const inp = document.getElementById('ap-amount');
            inp.value = v;
            document.querySelectorAll('.ap-chip').forEach(c => c.classList.toggle('on', c.innerText.replace(/\\D/g,'') == v));
        };

        window.apStartPayment = async () => {
            if (apBusy) return;
            if (!apCfg.enabled) return showToast('Auto payment abhi available nahi hai', 'error');
            const amt = Math.round(parseFloat(document.getElementById('ap-amount').value) * 100) / 100;
            const phone = (document.getElementById('ap-phone').value || '').replace(/\\D/g, '');
            if (phone && phone.length !== 10) return showToast('Mobile number 10 digit ka ho ya khali chhodo', 'error');
            if (!amt || isNaN(amt)) return showToast('Please enter valid amount', 'error');
            if (amt < apCfg.min) return showToast(\`Minimum deposit ₹\${apMoney(apCfg.min)} hai\`, 'error');
            if (amt > apCfg.max) return showToast(\`Maximum deposit ₹\${apMoney(apCfg.max)} hai\`, 'error');

            // agar pehle ka order abhi bhi chal raha hai to wahi resume karo
            const old = apGetPending();
            if (old && old.uid === currentUserId && Date.now() < old.expiresAt && Math.abs(old.amount - amt) < 0.001 && old.checkoutUrl && (!apPick || old.gatewayId === apPick)) { apShowPay(old); return; }

            apBusy = true;
            const btn = document.getElementById('ap-pay-btn');
            btn.disabled = true;
            btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Creating order...';
            try {
                let back = '';
                if (/^https?:$/i.test(location.protocol)) back = (location.origin + location.pathname + '?ap=return').slice(0, 480);
                const o = await apApi('/api/pay/create', { uid: currentUserId, amount: amt, gatewayId: apPick || undefined, name: String(userData.username || 'user').slice(0, 60), phone: phone || String(pxPay.defaultPhone || '9000000000').replace(/\\D/g, '').slice(0, 10), returnUrl: back });
                apSavePending({ gwId: o.orderId, uid: currentUserId, amount: amt, expiresAt: o.expiresAt, checkoutUrl: o.checkoutUrl, qr: o.qr || '', gatewayName: o.gatewayName || '', gatewayId: o.gatewayId || '' });
                apShowPay(apGetPending());
            } catch (e) {
                showToast(e.message || 'Payment start failed', 'error');
            } finally {
                apBusy = false;
                btn.disabled = false;
                btn.innerHTML = '<i class="fas fa-plus-circle"></i> Add Balance';
            }
        };

        function apShow(html) {
            clearInterval(apTimerInt);
            const _m = document.getElementById('ap-modal'); _m.classList.remove('wide'); _m.innerHTML = html;
            document.getElementById('ap-overlay').classList.remove('hidden');
        }

        // ---- payment screen: order id + live status + QR + button to open the gateway page ----
        function apShowPay(p, note) {
            apWatchId++;
            const qr = /^(https:\\/\\/.+\\.(png|jpe?g|webp|svg)(\\?.*)?|data:image\\/(png|jpeg|webp);base64,[A-Za-z0-9+\\/=]+)$/i.test(p.qr || '') ? p.qr : '';
            apShow(\`<div class="ap-ico wait"><i class="fas fa-qrcode"></i></div>
                <h3>Complete Your Payment</h3>
                <p>₹\${apMoney(p.amount)} ka UPI payment karo. Payment hote hi balance apne aap add ho jayega.</p>
                \${qr ? \`<div style="background:#fff;border-radius:14px;padding:10px;margin:10px auto;width:190px;"><img src="\${apEsc(qr)}" alt="UPI QR" style="width:170px;height:170px;display:block;" referrerpolicy="no-referrer"></div>\` : ''}
                <div class="ap-rows">
                    <div>Order ID<b style="font-size:11px;word-break:break-all;">\${apEsc(p.gwId)}</b></div>
                    <div>Gateway<b>\${apEsc(p.gatewayName || 'UPI')}</b></div>
                    <div>Status<b id="ap-status-line" style="color:#f5a524;">Pending</b></div>
                    <div>Time left<b id="ap-left">--:--</b></div>
                </div>
                \${note ? \`<p id="ap-note" style="color:#ff6b81;font-size:12px;">\${apEsc(note)}</p>\` : '<p id="ap-note" style="font-size:12px;"></p>'}
                <button class="ap-btn" style="margin-top:10px" type="button" onclick="apGoGateway()"><i class="fas fa-external-link-alt"></i> Open Payment Page</button>
                <button class="ap-btn2" type="button" onclick="apCheckNow()">I have paid - Check status</button>
                <button class="ap-btn2" type="button" onclick="apCancelPending()">Cancel</button>\`);
            const tick = () => {
                const left = Math.max(0, Math.floor((p.expiresAt - Date.now()) / 1000));
                const el = document.getElementById('ap-left');
                if (el) el.innerText = String(Math.floor(left / 60)).padStart(2, '0') + ':' + String(left % 60).padStart(2, '0');
                if (left <= 0) clearInterval(apTimerInt);
            };
            tick(); apTimerInt = setInterval(tick, 1000);
            apWatch(p);
        }
        window.apGoGateway = () => {
            const p = apGetPending();
            if (!p || !p.checkoutUrl || !/^https:\\/\\//i.test(p.checkoutUrl)) return;
            try { (window.top || window).location.href = p.checkoutUrl; }
            catch (e) { window.open(p.checkoutUrl, '_blank'); }
        };
        window.apContinue = () => { const p = apGetPending(); if (p) apShowPay(p); };

        // Server-side verification only. The server asks the gateway, compares order id + amount, and credits ONCE.
        async function apVerifyOnce(p) {
            return apApi('/api/pay/verify', { orderId: p.gwId, uid: p.uid });
        }
        function apFinish(p, v) {   // returns true when the order is finished (success or definitive failure)
            if (v.status === 'success') { apClearPending(); apWatchId++; apShowSuccess({ amount: v.amount, balance: v.balance, reference: v.reference, orderId: v.orderId, bonus: v.bonus }); return true; }
            if (v.status === 'expired') { apClearPending(); apWatchId++; apShowFailed('Payment time expire ho gaya. Agar paise cut hue hain to order ID ke saath admin se contact karo: ' + p.gwId); return true; }
            if (v.status === 'failed') { apClearPending(); apWatchId++; apShowFailed(v.message || 'Payment fail hui.'); return true; }
            return false;
        }
        async function apWatch(p) {
            const myId = apWatchId;
            while (myId === apWatchId) {
                await apSleep(4000);
                if (myId !== apWatchId) return;
                try {
                    const v = await apVerifyOnce(p);
                    if (myId !== apWatchId) return;
                    if (apFinish(p, v)) return;
                    const n = document.getElementById('ap-note'); if (n) n.innerText = v.status === 'error' ? ('Gateway: ' + v.message) : '';
                } catch (e) {
                    if (e.code === 'ENOTFOUND' || e.code === 'EFORBIDDEN') { apClearPending(); apWatchId++; apShowFailed(e.message); return; }
                    const n = document.getElementById('ap-note'); if (n) n.innerText = e.message;
                }
                if (Date.now() > p.expiresAt + 15 * 60000) { apClearPending(); apWatchId++; apShowFailed('Payment receive nahi hui aur order expire ho gaya.'); return; }
            }
        }

        window.apCloseModal = () => { apWatchId++; clearInterval(apTimerInt); document.getElementById('ap-modal').classList.remove('wide'); document.getElementById('ap-overlay').classList.add('hidden'); };

        function apShowVerifying() {
            apShow(\`<div class="ap-ico wait"><div class="ap-spin"></div></div><h3>Verifying Payment</h3><p>Please wait, aapki payment check ho rahi hai...</p>\`);
        }
        function apShowSuccess(r) {
            apShow(\`<div class="ap-ico ok"><i class="fas fa-check"></i></div>
                <h3>Payment Successful</h3><p>Aapka balance add ho gaya hai.</p>
                <div class="ap-rows">
                    <div>Amount Added<b class="g">+₹\${apMoney(r.amount)}</b></div>
                    <div>New Balance<b>₹\${apMoney(r.balance)}</b></div>
                    \${r.orderId ? \`<div>Order ID<b style="font-size:11px;word-break:break-all;">\${apEsc(r.orderId)}</b></div>\` : ''}
                    \${r.bonus ? \`<div>Bonus<b class="g">+₹\${apMoney(r.bonus)}</b></div>\` : ''}
                    \${r.reference ? \`<div>Reference<b>\${apEsc(r.reference)}</b></div>\` : ''}
                </div>
                <button class="ap-btn" type="button" onclick="apCloseModal(); switchTab('Dashboard')">Done</button>\`);
        }
        function apShowFailed(msg) {
            apShow(\`<div class="ap-ico bad"><i class="fas fa-times"></i></div><h3>Payment Not Completed</h3><p>\${apEsc(msg)}</p>
                <button class="ap-btn" style="margin-top:20px" type="button" onclick="apCloseModal(); switchTab('AddFunds')">Try Again</button>\`);
        }

        window.apCancelPending = async () => {
            const p = apGetPending();
            if (p) { try { await apApi('/api/pay/cancel', { orderId: p.gwId, uid: p.uid }); } catch (e) { console.warn('[cancel]', e.message); } }
            apWatchId++; apClearPending(); apCloseModal();
        };
        window.apCheckNow = async () => {
            const p = apGetPending(); if (!p) return;
            apShowVerifying();
            try { const v = await apVerifyOnce(p); if (apFinish(p, v)) return; apShowPay(p, v.status === 'error' ? ('Gateway: ' + v.message) : 'Payment abhi receive nahi hui. Pay karke 10-20 sec baad dobara check karo.'); }
            catch (e) { apShowPay(p, e.message); }
        };

        async function apResume() {
            if (apResumed || apInIframe) return;
            apResumed = true;
            const cameBack = new URLSearchParams(location.search).get('ap') === 'return';
            if (cameBack) history.replaceState(null, '', location.pathname);
            const p = apGetPending();
            if (!p || p.uid !== currentUserId) return;
            if (Date.now() > p.expiresAt + 24 * 3600000) { apClearPending(); return; }
            apShowVerifying();
            try { const v = await apVerifyOnce(p); if (apFinish(p, v)) return; apShowPay(p); }
            catch (e) { if (e.code === 'ENOTFOUND') { apClearPending(); apCloseModal(); } else apShowPay(p, e.message); }
        }

        function syncUserDataLogs(uid) {
            onValue(ref(db, \`users/\${uid}\`), (snapshot) => {
                if(snapshot.exists()) {
                    userData = snapshot.val();
                }
                const currentBalance = parseFloat(userData.balance || 0.00).toFixed(2);
                document.getElementById('reseller-balance').innerText = currentBalance;
                document.getElementById('menu-balance-label').innerText = currentBalance;
                ['bk-bal', 'dp-bal'].forEach(i => { const e = document.getElementById(i); if (e) e.innerText = currentBalance; });
                renderDeposits();
                document.getElementById('ap-current-balance').innerText = apMoney(userData.balance);
                
                const formatUser = userData.username ? userData.username.charAt(0).toUpperCase() + userData.username.slice(1) : "Reseller";
                document.getElementById('menu-username-label').innerText = formatUser;
                
                // Profile view field strings setup sync
                document.getElementById('profile-username').value = userData.username ? userData.username.toUpperCase() : "";
                { const wn = document.getElementById('wc-name'); if (wn) {
                    wn.innerText = userData.username ? userData.username.toUpperCase() : 'USER';
                    const wr = document.getElementById('wc-role'), isR = userData.role === 'Reseller';
                    wr.innerHTML = isR ? '<i class="fas fa-crown"></i> RESELLER' : 'USER'; wr.classList.toggle('gold', isR);
                    const wa = document.getElementById('wc-av'), na = document.querySelector('.nav-avatar'); if (wa && na && !wa.src.startsWith('data:')) wa.src = na.src;
                } }
                document.getElementById('profile-role').value = (userData.role || "User").toUpperCase();
                document.getElementById('total-resellers-card').style.display = userData.role === "Reseller" ? "" : "none";
                renderBuyKeysGrid();
                renderResellerCard(); renderMyResellers(); renderRefer(); renderTickets(); renderRefCard(); v3Render();
                if (bkCurrent) renderBkModal();
                document.getElementById('profile-balance').value = \`₹\${parseFloat(userData.balance || 0).toFixed(2)}\`;


                renderKeysList(userData.generatedKeys);
                renderHistoryList(userData.transactions);
            });
        }

        function initLeaderboardSync() {
            onValue(ref(db, 'users'), (snapshot) => {
                const target = document.getElementById('leaderboard-target-rows');
                if(!snapshot.exists()) {
                    target.innerHTML = \`<div class="empty-state">No users registered yet.</div>\`;
                    return;
                }

                let usersList = [];
                snapshot.forEach((childSnapshot) => {
                    const data = childSnapshot.val();
                    let keyCount = 0;
                    
                    if (data.generatedKeys) {
                        keyCount = Object.values(data.generatedKeys).filter(k => k && k.source === 'stock').length;
                    } else if (data.keyCount) {
                        keyCount = parseInt(data.keyCount) || 0;
                    }

                    if (keyCount > 0) {
                        let formattedUsername = data.username ? data.username.toUpperCase() : 'UNKNOWN';
                        usersList.push({
                            username: \`@\${formattedUsername}\`,
                            role: data.role || "User",
                            keys: keyCount,
                            balance: parseFloat(data.balance || 0)
                        });
                    }
                });

                if(usersList.length === 0) {
                    target.innerHTML = \`<div class="empty-state">No users have bought keys yet.</div>\`;
                    return;
                }

                usersList.sort((a, b) => {
                    if (b.keys !== a.keys) {
                        return b.keys - a.keys;
                    }
                    return b.balance - a.balance; 
                });

                const topFive = usersList.slice(0, 5);

                target.innerHTML = '';
                topFive.forEach((u, index) => {
                    target.innerHTML += \`
                        <div class="lead-row-item">
                            <span class="lead-rank">#\${index + 1}</span>
                            <span class="lead-user">\${u.username}</span>
                            <div><span class="role-badge">\${u.role}</span></div>
                            <span class="lead-keys-count">\${u.keys}=Key</span>
                        </div>\`;
                });
            });
        }

        function syncSalesAndCounters() {
            onValue(ref(db, 'users'), (snapshot) => {
                let totalResellers = 0;
                let myTodaySales = 0;
                let myMonthSales = 0;

                const todayStr = new Date().toLocaleDateString();
                const currentMonth = new Date().getMonth();
                const currentYear = new Date().getFullYear();

                if (snapshot.exists()) {
                    snapshot.forEach((userSnap) => {
                        const uid = userSnap.key;
                        const uData = userSnap.val();



                        if (uid === currentUserId && uData.generatedKeys) {
                            Object.values(uData.generatedKeys).forEach(key => {
                                const keyDate = new Date(key.timestamp);
                                const qty = parseInt(key.qty || 1);

                                if (keyDate.toLocaleDateString() === todayStr) {
                                    myTodaySales += qty;
                                }

                                if (keyDate.getMonth() === currentMonth && keyDate.getFullYear() === currentYear) {
                                    myMonthSales += qty;
                                }
                            });
                        }
                    });
                }


                document.getElementById('count-today-sales').innerText = myTodaySales;
                document.getElementById('count-month-sales').innerText = myMonthSales;

                document.getElementById('today-sales-me').innerText = \`Me: \${myTodaySales}\`;
                document.getElementById('today-sales-r').innerText = \`R: 0\`;
                document.getElementById('month-sales-me').innerText = \`Me: \${myMonthSales}\`;
                document.getElementById('month-sales-r').innerText = \`R: 0\`;
            });
        }

        function renderKeysList(keysObj) {
            const target = document.getElementById('my-keys-list-target');
            // Only keys that came from admin stock are real; older auto-generated records are hidden.
            if (keysObj) {
                keysObj = Object.fromEntries(Object.entries(keysObj).filter(([, k]) => k && k.source === 'stock' && (!mkSearch || \`\${k.product} \${k.duration} \${k.keyCode}\`.toLowerCase().includes(mkSearch))));
                if (!Object.keys(keysObj).length) keysObj = null;
            }
            if(!keysObj) {
                target.innerHTML = \`<div class="empty-state glass">No inventory keys generated yet.</div>\`;
                return;
            }
            target.innerHTML = '';
            
            Object.values(keysObj).reverse().forEach(k => {
                const card = document.createElement('div');
                card.className = 'data-item-card glass';
                
                card.innerHTML = \`
                    <div class="item-details-left">
                        <span class="item-title-main">\${escH(k.product)}</span>
                        <span class="item-sub-meta">Duration: \${escH(k.duration)} | Qty: \${escH(k.qty)}</span>
                        <div class="key-row">
                            <div class="key-display-box">\${escH(k.keyCode)}</div>
                            <button class="inline-copy-btn" title="Copy Key">
                                <i class="far fa-copy"></i>
                            </button>
                        </div>
                    </div>
                    <span class="item-badge-right badge-info">Active</span>\`;
                
                const copyBtn = card.querySelector('.inline-copy-btn');
                copyBtn.addEventListener('click', () => {
                    executeClipboardCopy(k.keyCode);
                });
                
                target.appendChild(card);
            });
        }

        function renderHistoryList(historyObj) {
            const target = document.getElementById('history-list-target');
            if(!historyObj) {
                target.innerHTML = \`<div class="empty-state glass">No generated stats data records found.</div>\`;
                return;
            }
            target.innerHTML = '';
            Object.values(historyObj).sort((a, b) => (Number(a && a.ts) || 0) - (Number(b && b.ts) || 0)).reverse().forEach(h => {
                if (!h || typeof h !== 'object') return;
                const isDeposit = ['Deposit', 'SubSeller_Refund', 'Bonus', 'Commission'].includes(h.type);
                const sign = isDeposit ? '+' : '-';
                target.innerHTML += \`
                    <div class="data-item-card glass">
                        <div class="item-details-left">
                            <span class="item-title-main">\${escH(h.description)}</span>
                            <span class="item-sub-meta">\${escH(h.date || 'Just Now')}</span>
                        </div>
                        <span class="item-badge-right badge-info">\${sign}₹\${(parseFloat(h.amount) || 0).toFixed(2)}</span>
                    </div>\`;
            });
        }


        function bkEsc(t) { return String(t ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }


        async function payReferral(amount) {
            const r = userData.referredBy, pct = Number(rsCfg.commissionPct);
            if (!r || !(pct > 0) || !(amount > 0)) return;
            const c = Math.round(amount * pct) / 100;
            try {
                await runTransaction(ref(db, \`users/\${r}/balance\`), (b) => Math.round(((Number(b) || 0) + c) * 100) / 100);
                await push(ref(db, \`users/\${r}/transactions\`), { type: 'Commission', amount: c, description: \`Referral commission from \${userData.username}\`, date: new Date().toLocaleString() });
            } catch (e) {}
        }

        function renderMyResellers() { v3RenderNet(); }
        function renderMyResellersLegacy() {
            const box = document.getElementById('mr-list'); if (!box || !currentUserId) return;
            const mine = Object.entries(allUsers).filter(([id, u]) => u && u.referredBy === currentUserId);
            document.getElementById('mr-users').innerText = mine.length;
            document.getElementById('mr-res').innerText = mine.filter(([id, u]) => u.role === 'Reseller').length;
            document.getElementById('mr-min').innerText = rsCfg.minBalance;
            if (!mine.length) { box.innerHTML = '<div class="generator-card glass" style="text-align:center;color:var(--text-muted);">Abhi koi user aapke link se nahi juda. Refer And Earn se link share karo.</div>'; return; }
            box.innerHTML = mine.map(([id, u]) => {
                const bal = parseFloat(u.balance) || 0, isRes = u.role === 'Reseller';
                const btn = isRes ? '<span style="color:#22c55e;font-weight:700;">RESELLER</span>'
                    : (rsCfg.enabled && bal >= rsCfg.minBalance ? \`<button class="btn-main" style="width:auto;padding:8px 16px;" onclick="makeReseller('\${escH(id)}')">MAKE RESELLER</button>\`
                    : \`<span style="color:var(--text-muted);font-size:12px;">Balance ₹\${rsCfg.minBalance} chahiye</span>\`);
                return \`<div class="generator-card glass" style="margin-bottom:10px;display:flex;justify-content:space-between;align-items:center;gap:10px;"><div><b>@\${escH(u.username)}</b><div style="color:#00e5ff;font-size:12px;">✅ Ne aapke link se account banaya\${u.joinedAt ? ' • ' + new Date(u.joinedAt).toLocaleDateString() : ''}</div><div style="color:var(--text-muted);font-size:12px;">Balance: ₹\${bal.toFixed(2)}</div></div>\${btn}</div>\`;
            }).join('');
        }
        window.makeReseller = async (id) => {
            const u = allUsers[id];
            if (!u || u.referredBy !== currentUserId) return;
            if ((parseFloat(u.balance) || 0) < rsCfg.minBalance) return showToast(\`User ke wallet me kam se kam ₹\${rsCfg.minBalance} chahiye\`, 'error');
            try { await update(ref(db, \`users/\${id}\`), { role: 'Reseller' }); apNotify('reseller', id, 'referral'); showToast('User ab Reseller ban gaya!'); }
            catch (e) { showToast('Failed, try again', 'error'); }
        };

        function renderRefer() {
            const l = document.getElementById('rf-link'); if (!l || !currentUserId) return;
            l.value = location.origin + location.pathname + '?ref=' + currentUserId;
            document.getElementById('rf-pct').innerText = rsCfg.commissionPct;
            pzPaintRefer();
        }
        window.copyRefLink = () => { renderRefer(); executeClipboardCopy(document.getElementById('rf-link').value); };

        window.sendTicket = async () => {
            const subject = document.getElementById('tk-subject').value.trim();
            const message = document.getElementById('tk-msg').value.trim();
            if (!subject || !message) return showToast('Subject aur message dono likho', 'error');
            try {
                await push(ref(db, 'tickets'), { uid: currentUserId, username: userData.username || '', subject, message, status: 'open', reply: '', createdAt: Date.now() });
                document.getElementById('tk-subject').value = ''; document.getElementById('tk-msg').value = '';
                showToast('Ticket bhej diya!');
            } catch (e) { showToast('Ticket nahi gaya, try again', 'error'); }
        };
        function renderTickets() {
            const box = document.getElementById('tk-list'); if (!box || !currentUserId) return;
            const mine = Object.entries(allTickets).filter(([id, t]) => t && t.uid === currentUserId).sort((a, b) => b[1].createdAt - a[1].createdAt);
            box.innerHTML = mine.length ? mine.map(([id, t]) => \`<div class="generator-card glass" style="margin-bottom:10px;"><div style="display:flex;justify-content:space-between;gap:8px;"><b>\${escH(t.subject)}</b><span style="color:\${t.status === 'answered' ? '#22c55e' : '#f59e0b'};font-size:12px;">\${t.status === 'answered' ? 'ANSWERED' : 'OPEN'}</span></div><p style="margin:6px 0;color:var(--text-muted);font-size:13px;">\${escH(t.message)}</p>\${t.reply ? \`<div style="border-top:1px solid rgba(255,255,255,.1);padding-top:6px;font-size:13px;"><b>Admin:</b> \${escH(t.reply)}</div>\` : ''}</div>\`).join('')
                : '<div class="generator-card glass" style="text-align:center;color:var(--text-muted);">Koi ticket nahi.</div>';
        }

        window.changePassword = async () => {
            const o = document.getElementById('pw-old').value, n = document.getElementById('pw-new').value, n2 = document.getElementById('pw-new2').value;
            if (!o || !n) return showToast('Sab khane bharo', 'error');
            if (n.length < 6) return showToast('New password kam se kam 6 character ka ho', 'error');
            if (n !== n2) return showToast('New password match nahi kar raha', 'error');
            try {
                const cur = (await get(ref(db, \`users/\${currentUserId}/password\`))).val();
                if (cur !== o) return showToast('Current password galat hai', 'error');
                await update(ref(db, \`users/\${currentUserId}\`), { password: n });
                ['pw-old', 'pw-new', 'pw-new2'].forEach(i => document.getElementById(i).value = '');
                showToast('Password badal gaya!');
            } catch (e) { showToast('Failed, try again', 'error'); }
        };

        // ---- links / language / theme / extras ----
        window.openLink = (k) => { const u = siteLinks[k]; if (!u) return showToast('Admin ne ye link abhi set nahi kiya', 'error'); window.open(u, '_blank'); };
        window.mkSearchInput = (v) => { mkSearch = v.trim().toLowerCase(); renderKeysList(userData.generatedKeys); };
        window.mkReset = () => { document.getElementById('mk-search').value = ''; mkSearch = ''; renderKeysList(userData.generatedKeys); };
        window.dpTab = (t) => {
            ['upi', 'binance', 'bkash'].forEach(x => { document.getElementById('dp-' + x).style.display = x === t ? '' : 'none'; document.getElementById('dpb-' + x).classList.toggle('on', x === t); });
        };
        function renderDeposits() {
            const el = document.getElementById('dp-today'); if (!el) return;
            const today = new Date().toLocaleDateString();
            const d0 = new Date(); d0.setHours(0, 0, 0, 0);
            const sum = Object.values(userData.transactions || {}).filter(t => t && t.type === 'Deposit' && (t.ts ? Number(t.ts) >= d0.getTime() : String(t.date || '').startsWith(today))).reduce((a, t) => a + (Number(t.amount) || 0), 0);
            el.innerText = sum.toFixed(2);
        }
        window.setLang = (l) => {
            lang = l; localStorage.setItem('panel_lang', l);
            document.getElementById('lang-en').classList.toggle('on', l === 'en'); document.getElementById('lang-hi').classList.toggle('on', l === 'hi');
            const n = Number(siteLinks.safetyBalance) || 10;
            document.getElementById('sf-text').innerText = l === 'hi' ? \`अकाउंट सुरक्षा के लिए \${n}+ बैलेंस रखें।\` : \`Keep \${n}+ balance for account safety.\`;
        };

        function renderRefCard() {
            if (!currentUserId) return;
            try { pzPaintRefer(); } catch (e) {}
            const isRes = userData.role === 'Reseller';
            const mine = Object.values(allUsers).filter(u => u && u.referredBy === currentUserId);
            const target = Number(siteLinks.refTarget) || 30, pct = rsCfg.commissionPct;
            const set = (id, v) => { const e = document.getElementById(id); if (e) e.innerText = v; };
            set('fr-done', mine.length); set('fr-target', target); set('count-my-users', mine.length); set('count-my-resellers', mine.filter(u => u.role === 'Reseller').length);
            document.querySelectorAll('.fr-pct').forEach(e => e.innerText = pct);
            document.querySelectorAll('.fr-t2').forEach(e => e.innerText = target);
            document.querySelectorAll('.rs-min-t').forEach(e => e.innerText = Number(rsCfg.minBalance).toFixed(2));
            document.getElementById('fr-bar').style.width = Math.min(100, mine.length / target * 100) + '%';
            document.getElementById('free-ref-card').style.display = isRes ? 'none' : '';
            document.getElementById('reseller-only-cards').style.display = isRes ? '' : 'none';
            if (!isRes && !frDone && mine.length >= target) {
                frDone = true;
                update(ref(db, \`users/\${currentUserId}\`), { role: 'Reseller' }).then(() => { apNotify('reseller', currentUserId, 'free'); showToast('Badhai ho! Free Reseller ban gaye!'); }).catch(() => { frDone = false; });
            }
        }

        function renderResellerCard() {
            const c = document.getElementById('become-reseller-card'); if (!c) return;
            c.style.display = (rsCfg.enabled && userData.role !== 'Reseller') ? '' : 'none';
            document.getElementById('rs-min-amt').innerText = Number(rsCfg.minBalance).toFixed(2);
        }
        window.upgradeToReseller = async () => {
            if (userData.role === 'Reseller') return;
            if ((parseFloat(userData.balance) || 0) < rsCfg.minBalance) return showToast(\`Reseller banne ke liye wallet me kam se kam ₹\${rsCfg.minBalance} chahiye. Pehle Deposit karo.\`, 'error');
            try { await update(ref(db, \`users/\${currentUserId}\`), { role: 'Reseller' }); apNotify('reseller', currentUserId, 'upgrade'); showToast('Ab aap Reseller ho! Reseller rate unlock.'); }
            catch (e) { showToast('Upgrade failed, try again', 'error'); }
        };

        function setupLiveStoreListener() {
            onValue(ref(db, 'store_management'), (snapshot) => {
                liveDatabaseStore = snapshot.exists() ? snapshot.val() : {};
                renderBuyKeysGrid();
            });
            onValue(ref(db, 'store_products'), (snapshot) => {
                storeMetaCache = snapshot.exists() ? snapshot.val() : {};
                renderBuyKeysGrid();
            });
            onValue(ref(db, 'key_stock'), (snapshot) => {
                liveStock = snapshot.exists() ? snapshot.val() : {};
                if (bkCurrent) renderBkModal();
            });
            onValue(ref(db, 'site_settings/links'), (snapshot) => {
                siteLinks = snapshot.val() || {};
                const set = (id, v) => { const e = document.getElementById(id); if (e) e.innerText = v || 'Admin ne abhi details nahi daali.'; };
                set('dp-binance-txt', siteLinks.binanceText); set('dp-bkash-txt', siteLinks.bkashText);
                setLang(lang); renderRefCard(); try { v3BuildSupport(); v3PaintSocials(); } catch (e) {}
                const ab = document.getElementById('ann-bar'); if (ab) { ab.style.display = siteLinks.announcement ? '' : 'none'; document.getElementById('ann-text').textContent = siteLinks.announcement || ''; }
            });
            onValue(ref(db, 'users'), (snapshot) => { allUsers = snapshot.val() || {}; renderMyResellers(); renderRefCard(); });
            onValue(ref(db, 'tickets'), (snapshot) => { allTickets = snapshot.val() || {}; renderTickets(); });
            onValue(ref(db, 'site_settings/reseller_upgrade'), (snapshot) => {
                const d = snapshot.exists() ? snapshot.val() : {};
                rsCfg = { enabled: !!d.enabled, minBalance: Number(d.minBalance) || 10, commissionPct: d.commissionPct != null ? Number(d.commissionPct) : 1 };
                renderMyResellers(); renderRefer();
                renderResellerCard();
            });
            onValue(ref(db, 'supplier_settings'), (snapshot) => {
                const d = snapshot.exists() ? snapshot.val() : {};
                supCfg = { enabled: !!d.enabled && !!d.apiKey && !!d.masterKey, apiKey: d.apiKey || '', masterKey: d.masterKey || '' };
                renderBuyKeysGrid(); if (bkCurrent) renderBkModal();
            });
            onValue(ref(db, 'site_settings/maintenance'), (snapshot) => {
                siteMaint = snapshot.exists() ? snapshot.val() : {};
                applySiteMaint();
            });
            onValue(ref(db, 'product_maintenance'), (snapshot) => {
                productMaint = snapshot.exists() ? snapshot.val() : {};
                renderBuyKeysGrid();
            });
            try { pxAttach(); } catch (e) { console.error('pxAttach', e); }
        }

        function getBkProducts() {
            return Object.keys(liveDatabaseStore || {}).map(key => {
                const plansObj = liveDatabaseStore[key] || {};
                const meta = storeMetaCache[key] || {};
                const first = Object.values(plansObj).find(v => v && typeof v === 'object') || {};
                const plans = Object.keys(plansObj).filter(pk => plansObj[pk] && typeof plansObj[pk] === 'object').map(pk => ({
                    pk: pk,
                    days: plansObj[pk].daysPlan || pk,
                    price: parseFloat((userData.role === "Reseller" && plansObj[pk].resellerPrice != null ? plansObj[pk].resellerPrice : plansObj[pk].priceRate) || 0)
                })).filter(p => !isNaN(p.price));
                const tags = Array.isArray(meta.tags) ? meta.tags : Object.keys(meta.tags || {});
                return { key, name: meta.name || first.productName || key, tags, imageUrl: meta.imageUrl || '', downloadUrl: meta.downloadUrl || '', supplierPid: meta.supplierPid || '', game: String(meta.game || '').trim().toUpperCase(), videoUrl: meta.videoUrl || '', badge: String(meta.badge || '').toUpperCase(), features: (Array.isArray(meta.features) ? meta.features : String(meta.features || '').split('\\n')).map(x => String(x).trim()).filter(Boolean), plans };
            }).filter(p => p.plans.length && String((storeMetaCache[p.key] || {}).status || 'ACTIVE').toUpperCase() !== 'INACTIVE');
        }

        function renderBuyKeysGrid() {
            const grid = document.getElementById('bk-grid');
            if (!grid) return;
            const all = getBkProducts();
            const q = bkSearch.trim().toLowerCase();
            const list = v3SortList(all.filter(p => (bkFilter === 'ALL' || p.tags.includes(bkFilter)) && (bkGame === 'ALL' || p.game === bkGame) && (!q || p.name.toLowerCase().includes(q))));
            document.querySelectorAll('.bk-chip:not(.bk-gchip)').forEach(c => c.classList.toggle('active', c.dataset.tag === bkFilter));
            const gbox = document.getElementById('bk-games');
            if (gbox) { const games = ['ALL', ...new Set(all.map(p => p.game).filter(Boolean))]; gbox.innerHTML = games.map(g => \`<button class="bk-chip bk-gchip \${g === bkGame ? 'active' : ''}" onclick="bkSetGame(decodeURIComponent('\${encodeURIComponent(g)}'))">\${g === 'ALL' ? 'ALL GAMES' : bkEsc(g)}</button>\`).join(''); }
            if (!list.length) {
                grid.innerHTML = \`<div class="bk-empty">\${all.length ? 'Koi product nahi mila' : 'No products uploaded by Admin'}</div>\`;
                return;
            }
            grid.innerHTML = list.map(p => {
                const minPrice = Math.min(...p.plans.map(x => x.price));
                const img = p.imageUrl
                    ? \`<img class="bk-img" src="\${bkEsc(p.imageUrl)}" alt="">\`
                    : \`<div class="bk-img bk-img-ph"><i class="fas fa-key"></i></div>\`;
                const tags = p.tags.map(t => \`<span class="bk-tag"><i class="fas fa-tag"></i>\${bkEsc(t)}</span>\`).join('');
                const isMaint = !!productMaint[p.key];
                const key = bkEsc(p.key);
                const badges = (p.tags[0] ? \`<span class="bk-badge">\${bkEsc(p.tags[0])}</span>\` : '') + (p.game ? \`<span class="bk-badge g">\${bkEsc(p.game)}</span>\` : '');
                const media = \`<div class="bk-media">\${img}<div class="bk-badges">\${badges}</div>\${p.badge ? \`<span class="bk-ribbon bk-rb-\${p.badge === 'NEW' ? 'new' : (p.badge === 'HOT' ? 'hot' : 'best')}">\${p.badge === 'HOT' ? '<i class="fas fa-fire"></i> ' : (p.badge === 'NEW' ? '<i class="fas fa-bolt"></i> ' : '<i class="fas fa-trophy"></i> ')}\${bkEsc(p.badge)}</span>\` : ''}\${p.videoUrl ? \`<button class="bk-play" onclick="bkVideo('\${key}')" aria-label="Play"><i class="fas fa-play"></i></button>\` : ''}</div>\`;
                const feats = p.features.length ? \`<div class="bk-feats" id="bkf-\${key}">\${p.features.map((f, i) => \`<div class="bk-feat \${i >= 3 ? 'bk-feat-more' : ''}"><i class="fas fa-bolt" style="color:#8ea2ff;"></i> \${bkEsc(f)}</div>\`).join('')}</div>\${p.features.length > 3 ? \`<div class="bk-more" onclick="bkToggleFeat('\${key}')"><i class="fas fa-chevron-down"></i></div>\` : ''}\` : '';
                const rows = (!isMaint && bkPlansOpen[p.key]) ? p.plans.map((pl, i) => {
                    const av = bkStockCount(p.key, pl.pk);
                    return \`<div class="bk-prow"><div><div class="pn">\${bkEsc(pl.days)}</div><div class="pp">₹\${Number.isInteger(pl.price) ? pl.price : pl.price.toFixed(2)}</div></div>\${av < 1 ? '<span class="bk-sold">SOLD OUT</span>' : \`<div style="display:flex;align-items:center;"><input class="bk-q" type="number" min="1" max="100" value="1" id="bkq-\${key}-\${i}"><button class="bk-bybtn" onclick="bkBuyRow('\${key}', \${i})">BUY</button></div>\`}</div>\`;
                }).join('') : '';
                return \`<div class="bk-card \${isMaint ? 'bk-card-maint' : ''}">
                    \${media}
                    <div class="bk-name">\${bkEsc(p.name)}</div>
                    \${pxInfoRow(p)}
                    \${isMaint ? '<div style="text-align:center;"><span class="bk-maint-tag"><i class="fas fa-tools"></i> Under maintenance</span></div>' : ''}
                    \${feats}
                    \${isMaint ? \`<button class="bk-buy bk-maint" disabled><i class="fas fa-tools"></i> Maintenance</button>\` : \`
                    <div class="bk-act">
                        <button onclick="bkDownload('\${key}')"><i class="fas fa-file-arrow-down"></i> CHECK UPDATE FILE</button>
                        <button class="vid" onclick="bkVideo('\${key}')"><i class="fas fa-play"></i> CHECK VIDEO / FEEDBACK</button>
                        <button class="bk-pk" onclick="bkTogglePlans('\${key}')">\${userData.role === 'Reseller' ? 'BUY RESELLER KEY' : 'PURCHASE KEY'}</button>
                    </div>\${rows}\`}
                </div>\`;
            }).join('');
        }

        window.bkSetFilter = (t) => { bkFilter = t; renderBuyKeysGrid(); };
        window.bkTogglePlans = (k) => { bkPlansOpen[k] = !bkPlansOpen[k]; renderBuyKeysGrid(); };
        window.bkBuyRow = (k, i) => {
            const p = getBkProducts().find(x => x.key === k); if (!p) return;
            if (productMaint[k]) return showToast('Ye product abhi maintenance me hai', 'error');
            const el = document.getElementById(\`bkq-\${k}-\${i}\`);
            bkCurrent = p; bkPlanIdx = i; bkQty = Math.max(1, Math.min(100, parseInt(el && el.value) || 1));
            window.bkConfirmBuy();
        };
        window.bkSetGame = (g) => { bkGame = g; renderBuyKeysGrid(); };
        window.bkToggleFeat = (k) => { const e = document.getElementById('bkf-' + k); if (e) e.classList.toggle('open'); };
        window.bkVideo = (k) => { const p = getBkProducts().find(x => x.key === k); if (!p || !p.videoUrl) return showToast('Video link admin ne abhi set nahi kiya', 'error'); window.open(p.videoUrl, '_blank'); };
        window.bkSearchInput = (v) => { bkSearch = v; renderBuyKeysGrid(); };

        function bkStockCount(productKey, planKey) {
            if (bkSupPid(productKey)) return 100; // auto supplier: stock hamesha available
            const o = (liveStock[productKey] || {})[planKey] || {};
            return Object.keys(o).length;
        }

        function renderBkModal() {
            if (!bkCurrent) return;
            const p = getBkProducts().find(x => x.key === bkCurrent.key);
            if (!p) { bkCurrent = null; document.getElementById('bk-modal').classList.add('hidden'); return; }
            if (bkPlanIdx >= p.plans.length) bkPlanIdx = 0;
            document.getElementById('bk-modal-title').innerText = p.name;
            document.getElementById('bk-modal-plans').innerHTML = p.plans.map((pl, i) =>
                \`<button type="button" class="bk-plan \${i === bkPlanIdx ? 'active' : ''}" onclick="bkPickPlan(\${i})"><span>\${bkEsc(pl.days)}</span><b>₹\${pl.price.toFixed(2)}</b></button>\`
            ).join('');
            document.getElementById('bk-qty').innerText = bkQty;
            const pl = p.plans[bkPlanIdx];
            document.getElementById('bk-modal-total').innerText = \`₹\${((pl ? pl.price : 0) * bkQty).toFixed(2)}\`;
            const btn = document.getElementById('bk-confirm');
            const avail = pl ? bkStockCount(p.key, pl.pk) : 0;
            const inStock = avail >= bkQty;
            btn.disabled = !inStock;
            btn.innerText = inStock ? 'BUY KEYS' : (avail ? \`ONLY \${avail} IN STOCK\` : 'OUT OF STOCK');
            try { v3ShortBar(p, pl); } catch (e) {}
        }

        window.bkOpenBuy = (key) => {
            const p = getBkProducts().find(x => x.key === key);
            if (!p) return showToast("Product not available!", "error");
            if (productMaint[key]) return showToast("Ye product abhi maintenance me hai", "error");
            bkCurrent = p; bkPlanIdx = 0; bkQty = 1;
            renderBkModal();
            document.getElementById('bk-modal').classList.remove('hidden');
        };
        window.bkCloseBuy = () => {
            document.getElementById('bk-modal').classList.add('hidden');
            bkCurrent = null;
        };
        window.bkPickPlan = (i) => { bkPlanIdx = i; renderBkModal(); };
        window.bkQtyChange = (d) => { bkQty = Math.max(1, bkQty + d); renderBkModal(); };
        window.bkDownload = (key) => {
            if (productMaint[key]) return showToast("Ye product abhi maintenance me hai", "error");
            const p = getBkProducts().find(x => x.key === key);
            if (!p) return;
            if (!p.downloadUrl) return showToast("Download link admin ne abhi set nahi kiya", "error");
            window.open(p.downloadUrl, '_blank');
        };

        // ---- AUTO KEY: supplier se turant key (proxy server ke through) ----
        async function bkBuyFromSupplier(p, plan, qty, totalCost, pid) {
            loader.classList.remove('hidden');
            let debited = false, keys = [];
            const refund = (amt) => runTransaction(ref(db, \`users/\${currentUserId}/balance\`), (c) => Math.round(((Number(c) || 0) + amt) * 100) / 100);
            try {
                const d = await runTransaction(ref(db, \`users/\${currentUserId}/balance\`), (c) => {
                    const cur = Number(c) || 0;
                    if (cur < totalCost) return;
                    return Math.round((cur - totalCost) * 100) / 100;
                });
                if (!d.committed) return showToast(\`Insufficient funds! Required: ₹\${totalCost.toFixed(2)}\`, 'error');
                debited = true;
                let j = null;
                try {
                    const res = await supFetch(SUPPLIER_URL, { method: 'POST',
                        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'x-master-key': supCfg.masterKey },
                        body: new URLSearchParams({ api_key: supCfg.apiKey, action: 'buy', product_id: pid, duration: plan.days, quantity: String(qty) }) });
                    j = await res.json().catch(() => null);
                } catch (e) { throw new Error('Supplier se connect nahi ho paya, paise wapas.'); }
                keys = j && Array.isArray(j.keys) ? j.keys.filter(Boolean) : (j && j.key ? [j.key] : []);
                if (!keys.length) throw new Error((j && (j.message || j.error)) || 'Key nahi mili');
                if (keys.length < qty) await refund((qty - keys.length) * plan.price); // adhoori mili to baaki paise wapas
                debited = false;
                try {
                    const nowIso = new Date().toISOString();
                    for (const k of keys) await push(ref(db, \`users/\${currentUserId}/generatedKeys\`), { product: p.name, duration: plan.days, qty: 1, keyCode: String(k), timestamp: nowIso, source: 'stock', supplier: true, price: plan.price });
                    await push(ref(db, \`users/\${currentUserId}/transactions\`), { type: 'Generation', amount: plan.price * keys.length, description: \`Generated \${keys.length} Key for \${p.name}\`, date: new Date().toLocaleString() });
                    await update(ref(db, \`users/\${currentUserId}\`), { keyCount: Object.keys(userData.generatedKeys || {}).length + keys.length });
                } catch (e) { alert('Keys save nahi hui, abhi copy kar lo:\\n' + keys.join('\\n')); }
                pxLogOrder(p, plan, keys.length, plan.price * keys.length, { supplierLegacy: true }); payReferral(totalCost); window.bkCloseBuy(); showToast('Keys generated successfully!'); switchTab('MyKeys');
            } catch (e) {
                if (debited) { try { await refund(totalCost); } catch (x) {} }
                showToast(e.message || 'Purchase failed, paise wapas', 'error');
            } finally { loader.classList.add('hidden'); }
        }

        window.bkConfirmBuy = async () => {
            if (!bkCurrent) return;
            const p = getBkProducts().find(x => x.key === bkCurrent.key);
            const plan = p && p.plans[bkPlanIdx];
            if (!plan) return showToast("Please select a duration first!", "error");
            if (productMaint[p.key]) return showToast("Ye product abhi maintenance me hai", "error");
            if (userData.status === "Banned") return showToast("Your account is suspended/banned!", "error");

            const qty = bkQty;
            const totalCost = plan.price * qty;
            let currentBal = parseFloat(userData.balance || 0.00);
            try { const lb = (await get(ref(db, \`users/\${currentUserId}/balance\`))).val(); if (lb != null) currentBal = parseFloat(lb) || 0; } catch (e) {}
            if (currentBal < totalCost) return v3Short(totalCost - currentBal, totalCost);
            const pxc = pxMapsFor(p.key, plan.pk);
            if (pxc.length) return pxBuyViaMappings(p, plan, qty, totalCost, pxc);
            const supPid = bkSupPid(p.key);
            if (supPid) return bkBuyFromSupplier(p, plan, qty, totalCost, supPid);
            const avail = bkStockCount(p.key, plan.pk);
            if (avail < qty) return showToast(\`Stock khatam! Abhi sirf \${avail} key available hai\`, "error");

            loader.classList.remove('hidden');
            const stockRef = ref(db, \`key_stock/\${p.key}/\${plan.pk}\`);
            let taken = [], debited = false;
            const refund = (amt) => runTransaction(ref(db, \`users/\${currentUserId}/balance\`), (c) => Math.round(((Number(c) || 0) + amt) * 100) / 100);
            try {
                // 1) atomic wallet debit (cannot go negative, cannot race with a deposit credited at the same moment)
                const d = await runTransaction(ref(db, \`users/\${currentUserId}/balance\`), (c) => { const cur = Number(c) || 0; if (cur < totalCost) return; return Math.round((cur - totalCost) * 100) / 100; });
                if (!d.committed) { showToast(\`Insufficient funds! Required: ₹\${totalCost.toFixed(2)}\`, 'error'); return; }
                debited = true;
                // 2) atomically take exactly \`qty\` real keys from admin stock
                const res = await runTransaction(stockRef, (cur) => {
                    taken = [];
                    const entries = cur ? Object.entries(cur) : [];
                    if (entries.length < qty) return; // abort: not enough stock
                    const rest = {};
                    entries.forEach(([id, val], i) => { if (i < qty) taken.push({ id, key: val }); else rest[id] = val; });
                    return rest;
                });
                if (!res.committed || taken.length !== qty) { throw Object.assign(new Error('Stock khatam ho gaya, paise wapas. Dobara try karo'), { stock: true }); }
                try {
                    const nowIso = new Date().toISOString();
                    const existing = userData.generatedKeys ? Object.values(userData.generatedKeys).filter(k => k && k.source === 'stock').length : 0;
                    for (const t of taken) {
                        await push(ref(db, \`users/\${currentUserId}/generatedKeys\`), { product: p.name, duration: plan.days, qty: 1, keyCode: t.key, timestamp: nowIso, source: 'stock', price: plan.price });
                    }
                    await push(ref(db, \`users/\${currentUserId}/transactions\`), { type: "Generation", amount: totalCost, description: \`Generated \${qty} Key for \${p.name}\`, date: new Date().toLocaleString(), ts: Date.now() });
                    await update(ref(db, \`users/\${currentUserId}\`), { keyCount: existing + taken.length });
                } catch (err) {
                    // keys could not be saved: put them back in stock; the catch below refunds the wallet
                    await runTransaction(stockRef, (cur) => { const o = cur || {}; taken.forEach(t => { o[t.id] = t.key; }); return o; });
                    throw err;
                }
                debited = false;
                pxLogOrder(p, plan, qty, totalCost, {}); payReferral(totalCost);
                window.bkCloseBuy();
                showToast("Keys generated successfully!");
                switchTab('MyKeys');
            } catch (e) {
                console.error('[buy]', e);
                if (debited) { try { await refund(totalCost); } catch (x) { console.error('[buy] refund failed', x); alert('Purchase fail hua aur refund bhi fail hua. Admin ko batao: ' + totalCost); } }
                showToast(e && e.stock ? e.message : 'Purchase failed, paise wapas. Dobara try karo.', 'error');
            } finally {
                loader.classList.add('hidden');
            }
        };

        /* --- PROFILE AND ENCRYPTED SECURITY HANDLER --- */
        document.getElementById('btn-update-security').onclick = async () => {
            const currPass = document.getElementById('security-curr-pass').value;
            const newPass = document.getElementById('security-new-pass').value;
            const confPass = document.getElementById('security-conf-pass').value;

            if (!currPass || !newPass || !confPass) {
                return showToast("Please fill all password fields!", "error");
            }
            if (currPass !== userData.password) {
                return showToast("Current password does not match!", "error");
            }
            if (newPass.length < 6) {
                return showToast("New password must be at least 6 characters long!", "error");
            }
            if (newPass !== confPass) {
                return showToast("New passwords do not match each other!", "error");
            }

            loader.classList.remove('hidden');

            try {
                await update(ref(db, \`users/\${currentUserId}\`), {
                    password: newPass
                });

                showToast("Security settings updated successfully!");
                
                document.getElementById('security-curr-pass').value = '';
                document.getElementById('security-new-pass').value = '';
                document.getElementById('security-conf-pass').value = '';

            } catch (err) {
                showToast("Database synchronization failed!", "error");
            } finally {
                loader.classList.add('hidden');
            }
        };

        /* --- LOGIN & REGISTRATION FLOWS --- */
        document.getElementById('btn-login').onclick = async () => {
            const username = document.getElementById('login-username').value.trim().toLowerCase();
            const pass = document.getElementById('login-pass').value;

            if(!username || !pass) return showToast("Enter all required credentials", "error");
            loader.classList.remove('hidden');

            try {
                const userSnapshot = await get(ref(db, 'users'));
                let matchedUid = null;
                let userObj = null;

                if (userSnapshot.exists()) {
                    userSnapshot.forEach((childSnapshot) => {
                        const data = childSnapshot.val();
                        if (((data.username && data.username.toLowerCase() === username) || (data.email && data.email.trim().toLowerCase() === username)) && data.password === pass) {
                            matchedUid = childSnapshot.key;
                            userObj = data;
                        }
                    });
                }

                if (matchedUid) {
                    if (userObj.status === "Banned") {
                        showToast("Your account is suspended/banned!", "error");
                    } else {
                        localStorage.setItem('panel_uid', matchedUid);
                        initUserSession(matchedUid);
                        showToast("Logged in securely!");
                    }
                } else {
                    showToast("Invalid Username or Password", "error");
                }
            } catch (err) {
                showToast("System connectivity error", "error");
            } finally {
                loader.classList.add('hidden');
            }
        };

        document.getElementById('btn-signup').onclick = async () => {
            const name = document.getElementById('signup-name').value.trim();
            const email = document.getElementById('signup-gmail').value.trim();
            const username = document.getElementById('signup-username').value.trim().toLowerCase();
            const pass = document.getElementById('signup-pass').value;

            if(!name || !email || !username || pass.length < 6) {
                return showToast("All fields are required, password min 6 chars", "error");
            }

            loader.classList.remove('hidden');

            try {
                const userSnapshot = await get(ref(db, 'users'));
                let usernameExists = false;

                if (userSnapshot.exists()) {
                    userSnapshot.forEach((childSnapshot) => {
                        const data = childSnapshot.val();
                        if (data.username && data.username.toLowerCase() === username) {
                            usernameExists = true;
                        }
                    });
                }

                if (usernameExists) {
                    showToast("Username already taken!", "error");
                    loader.classList.add('hidden');
                    return;
                }

                const newUid = "UID-" + Math.floor(100000 + Math.random() * 900000) + "-" + username;

                await set(ref(db, \`users/\${newUid}\`), { 
                    name: name,
                    email: email,
                    username: username, 
                    password: pass,
                    referredBy: localStorage.getItem('panel_ref') || '',
                    joinedAt: Date.now(),
                    balance: 0.00,
                    keyCount: 0,
                    role: "User",
                    status: "Active"
                });

                localStorage.setItem('panel_uid', newUid);
                initUserSession(newUid); apNotify('signup', newUid);
                showToast("Account registered successfully!");

            } catch (err) { 
                showToast("Registration configurations failed", "error"); 
            } finally {
                loader.classList.add('hidden');
            }
        };

        document.getElementById('btn-logout').onclick = async () => {
            if(sidebar.classList.contains('active')) toggleSidebar();
            localStorage.removeItem('panel_uid');
            currentUserId = null;
            mainApp.style.display = 'none';
            authScreen.classList.remove('hidden');
            document.getElementById('login-username').value = '';
            document.getElementById('login-pass').value = '';
            showToast("Logged out successfully");
        };

        /* =====================================================================
           ARYAN PLUS - ADDITIONS (existing code above is unchanged)
           Products list (NAME / PID ID / PRICE / DURATION / STATUS / CATEGORY / DESCRIPTION),
           Premium plans, API access, Telegram info, announcements + banners, branding,
           forgot-password request, multi gateway + supplier-mapping helpers.
           ===================================================================== */
        const pxLog = (action, detail) => { try { push(ref(db, 'user_activity'), { uid: currentUserId || '', action, detail: String(detail || '').slice(0, 200), ts: Date.now() }); } catch (e) {} };

        /* ---------- data helpers ---------- */
        function pxProducts() {
            return Object.keys(liveDatabaseStore || {}).map(key => {
                const plansObj = liveDatabaseStore[key] || {}; const meta = storeMetaCache[key] || {};
                const first = Object.values(plansObj).find(v => v && typeof v === 'object') || {};
                const plans = Object.keys(plansObj).filter(pk => plansObj[pk] && typeof plansObj[pk] === 'object').map(pk => {
                    const o = plansObj[pk]; const u = parseFloat(o.priceRate); const r = o.resellerPrice != null && o.resellerPrice !== '' ? parseFloat(o.resellerPrice) : null;
                    return { pk, days: String(o.daysPlan || pk), u: isNaN(u) ? 0 : u, r: (r == null || isNaN(r)) ? null : r };
                });
                const tags = Array.isArray(meta.tags) ? meta.tags : Object.keys(meta.tags || {});
                const category = String(meta.category || meta.game || tags[0] || 'GENERAL').trim().toUpperCase();
                const auto = (pk) => pxMapsFor(key, pk).length > 0 || bkSupPid(key);
                const maint = !!productMaint[key];
                const inactive = String(meta.status || 'ACTIVE').toUpperCase() === 'INACTIVE';
                const anyAvail = plans.some(pl => auto(pl.pk) || bkStockCount(key, pl.pk) > 0);
                const status = maint ? 'MAINTENANCE' : (anyAvail ? 'ACTIVE' : 'OUT OF STOCK');
                return { key, name: meta.name || first.productName || key, pid: meta.pid != null ? String(meta.pid) : '', category, status, inactive, description: meta.description || '', imageUrl: pxUrl(meta.thumbnailUrl || meta.imageUrl), bannerUrl: pxUrl(meta.bannerUrl), videoUrl: pxUrl(meta.videoUrl), plans, auto };
            }).filter(p => p.plans.length && !p.inactive).sort((a, b) => a.name.localeCompare(b.name));
        }
        function pxMapsFor(key, pk) {
            return Object.entries(pxMaps).map(([id, m]) => ({ id, ...m })).filter(m => m.productKey === key && m.planKey === pk && m.enabled !== false && pxSups[m.supplierId] && pxSups[m.supplierId].enabled !== false && pxSups[m.supplierId].apiKey)
                .sort((a, b) => (Number(a.priority) || 100) - (Number(b.priority) || 100));
        }
        const pxStatusCls = (s) => s === 'ACTIVE' ? 'ok' : s === 'MAINTENANCE' ? 'warn' : 'err';

        /* ---------- Products list ---------- */
        function pxChip(p, pl) {
            const mapped = p.auto(pl.pk); const st = bkStockCount(p.key, pl.pk);
            const tag = mapped ? '[AUTO API]' : (st > 0 ? \`[Stock: \${st}]\` : '[SOLD OUT]');
            const off = p.status === 'MAINTENANCE' || (!mapped && st < 1);
            return \`<button class="px-chip \${off ? 'off' : ''}" \${off ? 'disabled' : \`onclick="pxBuy('\${pxE(p.key)}','\${pxE(pl.pk)}')"\`}><b>\${pxE(pl.days.toUpperCase())}</b><span class="tg">\${tag}</span><span>U: <span class="pr">\${pxMoney(pl.u)}</span>\${pl.r != null ? \` | R: <span class="pr">\${pxMoney(pl.r)}</span>\` : ''}</span></button>\`;
        }
        function renderCatalog() {
            const box = document.getElementById('px-catalog'); if (!box) return;
            const all = pxProducts(); const cats = ['ALL', ...new Set(all.map(p => p.category))];
            const q = pxCat.q.trim().toLowerCase();
            const list = all.filter(p => (pxCat.cat === 'ALL' || p.category === pxCat.cat) && (pxCat.st === 'ALL' || p.status === pxCat.st) && (!q || (p.name + ' ' + p.pid + ' ' + p.category).toLowerCase().includes(q)));
            const keep = document.activeElement && document.activeElement.id === 'px-cq';
            box.innerHTML = \`<div class="px-head"><h2 class="px-title"><i class="fas fa-table-list"></i> Products List</h2><span class="px-sp"></span><span class="px-muted">\${list.length} of \${all.length} products • prices for <b>\${pxE(userData.role || 'User')}</b></span></div>
            <div class="px-card"><div class="px-row"><input class="px-in grow" id="px-cq" placeholder="Search NAME or PID ID..." value="\${pxE(pxCat.q)}" oninput="pxCatSet('q',this.value)"><select class="px-sel" onchange="pxCatSet('cat',this.value)">\${cats.map(c => \`<option \${c === pxCat.cat ? 'selected' : ''}>\${pxE(c)}</option>\`).join('')}</select><select class="px-sel" onchange="pxCatSet('st',this.value)">\${['ALL', 'ACTIVE', 'MAINTENANCE', 'OUT OF STOCK'].map(c => \`<option \${c === pxCat.st ? 'selected' : ''}>\${c}</option>\`).join('')}</select></div></div>
            <div class="px-ph"><div>NAME</div><div>PID ID</div><div>DURATION &amp; PRICE</div><div>STATUS</div><div>CATEGORY</div><div>DESCRIPTION</div></div>
            \${list.length ? list.map(p => \`<div class="px-pr px-card"><div class="c-n"><div class="cl">NAME</div><div class="px-nm"><span class="px-th">\${p.imageUrl ? \`<img src="\${pxE(p.imageUrl)}" alt="" loading="lazy">\` : '<i class="fas fa-key"></i>'}</span><span style="min-width:0;word-break:break-word">\${pxE(p.name)}</span></div></div>
              <div class="c-pid"><div class="cl">PID ID</div><span class="px-pid">\${pxE(p.pid || '—')}</span></div>
              <div class="c-p"><div class="cl">DURATION &amp; PRICE</div><div class="px-plans">\${p.plans.map(pl => pxChip(p, pl)).join('')}<button class="px-chip" onclick="pxDetail('\${pxE(p.key)}')" style="align-items:center;justify-content:center"><i class="fas fa-circle-info"></i><span>Details</span></button></div></div>
              <div class="c-st"><div class="cl">STATUS</div><span class="px-badge \${pxStatusCls(p.status)}">\${p.status}</span></div>
              <div class="c-cat"><div class="cl">CATEGORY</div><span class="px-badge info">\${pxE(p.category)}</span></div>
              <div class="c-d"><div class="cl">DESCRIPTION</div><div class="px-desc">\${pxE(p.description || '—')}</div></div></div>\`).join('') : '<div class="px-card px-muted" style="text-align:center;padding:30px">Koi product nahi mila</div>'}\`;
            if (keep) { const i = document.getElementById('px-cq'); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }
        }
        window.pxCatSet = (k, v) => { pxCat[k] = v; renderCatalog(); };
        window.pxBuy = (key, pk) => { switchTab('BuyKeys'); window.bkOpenBuy(key); const p = getBkProducts().find(x => x.key === key); const i = p ? p.plans.findIndex(x => x.pk === pk) : -1; if (i >= 0) window.bkPickPlan(i); };
        window.pxModal = (title, html) => { const o = document.createElement('div'); o.className = 'px-ov'; o.innerHTML = \`<div class="px-md"><div class="px-md-h"><b>\${title}</b><button class="px-btn ghost" style="min-height:34px;padding:6px 12px" data-x>&times;</button></div><div class="px-md-b">\${html}</div></div>\`; o.addEventListener('click', e => { if (e.target === o || e.target.closest('[data-x]')) o.remove(); }); document.body.appendChild(o); return o; };
        window.pxDetail = (key) => {
            const p = pxProducts().find(x => x.key === key); if (!p) return;
            const vid = p.videoUrl; let media = '';
            if (vid) media = /youtube\\.com|youtu\\.be/.test(vid) ? \`<div class="px-media"><iframe src="\${pxE(vid.replace('watch?v=', 'embed/').replace('youtu.be/', 'www.youtube.com/embed/'))}" allowfullscreen loading="lazy" referrerpolicy="no-referrer"></iframe></div>\` : \`<div class="px-media"><video src="\${pxE(vid)}" controls preload="metadata"></video></div>\`;
            else if (p.bannerUrl || p.imageUrl) media = \`<div class="px-media"><img src="\${pxE(p.bannerUrl || p.imageUrl)}" alt=""></div>\`;
            const prices = [...new Set(p.plans.map(x => pxMoney(x.u)))].join(' / ');
            pxModal(pxE(p.name), media + [['NAME', pxE(p.name)], ['PID ID', \`<span class="px-pid">\${pxE(p.pid || '—')}</span>\`], ['PRICE', prices], ['DURATION', p.plans.map(x => pxE(x.days.toUpperCase())).join(', ')], ['STATUS', \`<span class="px-badge \${pxStatusCls(p.status)}">\${p.status}</span>\`], ['CATEGORY', pxE(p.category)], ['DESCRIPTION', \`<span style="white-space:pre-wrap">\${pxE(p.description || '—')}</span>\`]].map(r => \`<div class="px-kv"><b>\${r[0]}</b><div>\${r[1]}</div></div>\`).join('') + \`<div class="px-plans" style="margin-top:14px">\${p.plans.map(pl => pxChip(p, pl)).join('')}</div>\`);
        };

        /* ---------- Premium plans ---------- */
        function renderPremium() {
            const box = document.getElementById('px-premium'); if (!box) return;
            const isR = userData.role === 'Reseller';
            const perks = [['fa-percent', 'Lower reseller price', 'Har product par R: price milta hai'], ['fa-code', 'API access', 'Apne bot / panel se key buy karo'], ['fa-gift', 'Referral commission', \`\${rsCfg.commissionPct}% har referral purchase par\`], ['fa-headset', 'Priority support', 'Tez reply']];
            box.innerHTML = \`<div class="px-head"><h2 class="px-title"><i class="fas fa-crown"></i> Premium Plans</h2></div>
            <div class="px-plan"><div class="px-card"><span class="px-badge \${isR ? '' : 'ok'}">\${isR ? 'AAPKA OLD PLAN' : 'AAPKA PLAN'}</span><h3 style="margin:10px 0 4px;font-size:22px">User</h3><div class="px-muted">Normal (U:) price par keys khareedo.</div></div>
            <div class="px-card"><span class="px-badge \${isR ? 'ok' : 'info'}">\${isR ? 'AAPKA PLAN' : 'UPGRADE'}</span><h3 style="margin:10px 0 4px;font-size:22px" class="px-rbtxt">Reseller</h3><div class="px-muted" style="margin-bottom:12px">\${rsCfg.enabled ? \`Wallet me kam se kam <b>\${pxMoney(rsCfg.minBalance)}</b> hona chahiye (paise katenge nahi).\` : 'Self-upgrade abhi admin ne band rakha hai. Referral target poora karke ya admin se Reseller ban sakte ho.'}</div>\${isR ? '<button class="px-btn ghost" disabled><i class="fas fa-check"></i> Active</button>' : \`<button class="px-btn" onclick="upgradeToReseller()" \${rsCfg.enabled ? '' : 'disabled'}><i class="fas fa-crown"></i> Upgrade Now</button>\`}</div></div>
            <div class="px-plan" style="grid-template-columns:repeat(auto-fit,minmax(210px,1fr))">\${perks.map(p => \`<div class="px-card"><i class="fas \${p[0]}" style="font-size:22px;color:#00e5ff"></i><h4 style="margin:8px 0 4px">\${p[1]}</h4><div class="px-muted">\${p[2]}</div></div>\`).join('')}</div>\`;
        }

        /* ---------- API / Reseller access ---------- */
        function pxGenKey() { const a = new Uint8Array(24); crypto.getRandomValues(a); return 'ak_' + [...a].map(b => b.toString(16).padStart(2, '0')).join(''); }
        function renderApi() {
            const box = document.getElementById('px-api'); if (!box) return;
            const isR = userData.role === 'Reseller'; const base = (pxApiCfg.baseUrl || location.origin).replace(/\\/$/, '');
            const connected = !!(pxApiCfg.enabled && base);
            if (!isR) { box.innerHTML = \`<div class="px-head"><h2 class="px-title"><i class="fas fa-code"></i> API / Reseller Access</h2></div><div class="px-card" style="text-align:center;padding:30px"><i class="fas fa-lock" style="font-size:30px;color:#00e5ff"></i><h3 style="margin:10px 0">API sirf Reseller ke liye hai</h3><div class="px-muted" style="margin-bottom:14px">Reseller ban kar apni API key lo.</div><button class="px-btn" onclick="switchTab('Premium')"><i class="fas fa-crown"></i> Premium Plans</button></div>\`; return; }
            const key = userData.apiKey || ''; const on = !!key && pxMyApi && pxMyApi.status !== 'revoked';
            const url = (base || 'https://YOUR-API-SERVER') + '/api/v1/order';
            const php = \`<?php\\n$ch = curl_init("\${url}");\\ncurl_setopt_array($ch, [\\n  CURLOPT_RETURNTRANSFER => true,\\n  CURLOPT_POST => true,\\n  CURLOPT_HTTPHEADER => [\\n    "Authorization: Bearer \${on ? 'YOUR_API_KEY' : 'YOUR_API_KEY'}",\\n    "Content-Type: application/json"\\n  ],\\n  CURLOPT_POSTFIELDS => json_encode(["pid" => "151", "duration" => "1 HOUR", "quantity" => 1]),\\n]);\\n$res = curl_exec($ch);\\ncurl_close($ch);\\necho $res;\`;
            box.innerHTML = \`<div class="px-head"><h2 class="px-title"><i class="fas fa-code"></i> API / Reseller Access</h2><span class="px-sp"></span><span class="px-badge \${connected ? 'ok' : 'warn'}">\${connected ? 'API SERVER CONNECTED' : 'API SERVER: NOT CONNECTED'}</span></div>
            \${connected ? '' : '<div class="px-card px-muted"><i class="fas fa-circle-info" style="color:#ffb020"></i> Admin ne abhi API server URL set nahi kiya, isliye key bana sakte ho par orders API se tab tak nahi chalenge jab tak server connect na ho.</div>'}
            <div class="px-card"><div class="px-row"><b class="px-rbtxt" style="font-size:16px"><i class="fas fa-key"></i> RESELLER API CODE</b>\${on ? '<span class="px-badge ok">ACTIVE</span>' : (key ? '<span class="px-badge err">REVOKED</span>' : '')}</div>
            \${key ? \`<div class="px-key"><span id="px-keytxt" style="flex:1">\${pxKeyShown ? pxE(key) : pxE(key.slice(0, 7)) + '••••••••••••••••••••••••'}</span></div><div class="px-row"><button class="px-btn" onclick="pxToggleKey()"><i class="fas \${pxKeyShown ? 'fa-eye-slash' : 'fa-eye'}"></i> \${pxKeyShown ? 'HIDE KEY' : 'SHOW KEY'}</button><button class="px-btn" onclick="pxCopyKey()"><i class="fas fa-copy"></i> COPY CODE</button><button class="px-btn ghost" onclick="pxMakeKey(true)"><i class="fas fa-rotate"></i> Regenerate</button>\${on ? '<button class="px-btn red" onclick="pxRevokeKey()"><i class="fas fa-ban"></i> Revoke</button>' : ''}</div>\` : \`<div class="px-muted" style="margin:10px 0">Aapke paas abhi API key nahi hai.</div><button class="px-btn" onclick="pxMakeKey(false)"><i class="fas fa-plus"></i> Create API Key</button>\`}</div>
            \${pzApiDocs(base)}\`;
        }
        window.pxToggleKey = () => { pxKeyShown = !pxKeyShown; renderApi(); };
        window.pxCopyKey = () => { if (userData.apiKey) executeClipboardCopy(userData.apiKey); };
        window.pxMakeKey = async (regen) => {
            if (regen && !confirm('Purani key turant band ho jayegi. Continue?')) return;
            const k = pxGenKey();
            try {
                // Save only the user's current key from the client. The server provisions
                // the api_clients record on the first API request using its Admin SDK.
                await update(ref(db, \`users/\${currentUserId}\`), { apiKey: k });
                pxMyApi = { uid: currentUserId, username: userData.username || '', status: 'active',
                    permissions: { 'products.read': true, 'balance.read': true, 'orders.create': true, 'orders.read': true }, rateLimit: 60, requests: 0 };
                pxKeyShown = true; renderApi(); showToast('API key ready');
            } catch (e) { showToast('Key save nahi hui: ' + (e?.message || 'Firebase error'), 'error'); }
        };
        window.pxRevokeKey = async () => { if (!confirm('API key revoke karni hai?')) return; try { await update(ref(db, \`api_clients/\${currentUserId}\`), { status: 'revoked', revokedAt: Date.now() }); showToast('Key revoked'); } catch (e) { showToast('Failed', 'error'); } };

        /* ---------- Telegram ---------- */
        function renderTg() {
            const box = document.getElementById('px-tg'); if (!box) return;
            const bot = pxTg.botUsername ? '@' + String(pxTg.botUsername).replace(/^@/, '') : '';
            box.innerHTML = \`<div class="px-head"><h2 class="px-title"><i class="fab fa-telegram"></i> Telegram</h2></div>
            <div class="px-card"><div class="px-row"><i class="fab fa-telegram" style="font-size:34px;color:#2aabee"></i><div class="px-sp"><b>\${bot ? 'Bot: ' + pxE(bot) : 'Telegram bot abhi set nahi hai'}</b><div class="px-muted">\${pxTg.enabled ? 'Admin ne Telegram enable kiya hai.' : 'Telegram notifications abhi Not connected hain.'}</div></div>\${bot ? \`<a class="px-btn" style="text-decoration:none" target="_blank" rel="noopener" href="https://t.me/\${pxE(bot.slice(1))}"><i class="fas fa-paper-plane"></i> Open Bot</a>\` : ''}\${siteLinks.telegramUrl && pxUrl(siteLinks.telegramUrl) ? \`<a class="px-btn ghost" style="text-decoration:none" target="_blank" rel="noopener" href="\${pxE(siteLinks.telegramUrl)}"><i class="fas fa-users"></i> Channel</a>\` : ''}</div></div>
            <div class="px-card"><b>Aapka Telegram username / chat ID</b><div class="px-muted" style="margin:4px 0 10px">Support aur updates ke liye save karo.</div><div class="px-row"><input class="px-in grow" id="px-tgid" placeholder="@username ya chat id" value="\${pxE(userData.telegram || '')}"><button class="px-btn" onclick="pxSaveTg()"><i class="fas fa-save"></i> Save</button></div></div>\`;
        }
        window.pxSaveTg = async () => { const v = document.getElementById('px-tgid').value.trim().slice(0, 60); try { await update(ref(db, \`users/\${currentUserId}\`), { telegram: v }); showToast('Saved'); } catch (e) { showToast('Failed', 'error'); } };

        /* ---------- announcements, banners, branding (live from Firebase) ---------- */
        function renderAnnouncements() {
            const dash = document.getElementById('view-Dashboard'); if (!dash) return;
            let c = document.getElementById('px-top'); if (!c) { c = document.createElement('div'); c.id = 'px-top'; const ab = document.getElementById('ann-bar'); ab.parentNode.insertBefore(c, ab); }
            const banners = (Array.isArray(pxBrand.banners) ? pxBrand.banners : Object.values(pxBrand.banners || {})).filter(b => b && pxUrl(b.url) && b.active !== false);
            const list = Object.values(pxAnns).filter(a => a && a.active !== false).sort((a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0) || (b.createdAt || 0) - (a.createdAt || 0)).slice(0, 4);
            c.innerHTML = (banners.length ? \`<div class="px-slider" id="px-slider">\${banners.map((b, i) => { const im = \`<img class="\${i === 0 ? 'on' : ''}" src="\${pxE(b.url)}" alt="\${pxE(b.title || '')}" loading="lazy">\`; return pxUrl(b.link) ? \`<a href="\${pxE(b.link)}" target="_blank" rel="noopener">\${im}</a>\` : im; }).join('')}</div>\` : '') + list.map(a => \`<div class="px-ann \${pxE(a.type || 'info')}"><i class="fas fa-bullhorn" style="color:#00e5ff;margin-top:3px"></i><div><b>\${pxE(a.title)}</b><div class="px-muted">\${pxE(a.body || '')}</div></div></div>\`).join('');
            clearInterval(pxSlideT); const imgs = c.querySelectorAll('#px-slider img'); if (imgs.length > 1) pxSlideT = setInterval(() => { imgs[pxSlide % imgs.length].classList.remove('on'); pxSlide++; imgs[pxSlide % imgs.length].classList.add('on'); }, 4500);
        }
        function applyBranding() {
            if (pxBrand.faviconUrl && pxUrl(pxBrand.faviconUrl)) { let l = document.querySelector('link[rel="icon"]'); if (!l) { l = document.createElement('link'); l.rel = 'icon'; document.head.appendChild(l); } l.href = pxBrand.faviconUrl; }
            if (pxBrand.siteName) { const t = document.querySelector('.sidebar-header-title'); if (t) t.textContent = pxBrand.siteName; }
            if (pxBrand.logoUrl && pxUrl(pxBrand.logoUrl)) { const b = document.querySelector('.sidebar-logo-icon-bg'); if (b) b.innerHTML = \`<img src="\${pxE(pxBrand.logoUrl)}" alt="" style="width:100%;height:100%;object-fit:contain;border-radius:inherit">\`; }
            renderAnnouncements();
        }

        /* ---------- forgot password request (admin sets a new password) ---------- */
        window.pxForgot = () => {
            const o = pxModal('Forgot password', \`<div class="px-muted" style="margin-bottom:12px">Username aur email daalo. Admin request dekh kar aapko naya password dega.</div><div class="col" style="display:flex;flex-direction:column;gap:10px"><input class="px-in" id="pf-u" placeholder="USER NAME"><input class="px-in" id="pf-e" type="email" placeholder="EMAIL ADDRESS"><input class="px-in" id="pf-n" placeholder="Telegram / note (optional)" maxlength="120"><button class="px-btn" id="pf-go"><i class="fas fa-paper-plane"></i> Send request</button></div>\`);
            o.querySelector('#pf-go').onclick = async () => {
                const u = o.querySelector('#pf-u').value.trim().toLowerCase(), e = o.querySelector('#pf-e').value.trim().toLowerCase();
                if (!u || !/^\\S+@\\S+\\.\\S+$/.test(e)) return showToast('Username aur sahi email daalo', 'error');
                try { await push(ref(db, 'password_requests'), { username: u, email: e, note: o.querySelector('#pf-n').value.trim(), status: 'pending', ts: Date.now() }); o.remove(); showToast('Request admin ko bhej di gayi'); } catch (x) { showToast('Request fail ho gayi', 'error'); }
            };
        };

        /* ---------- multi-gateway (ZapUPI / FAM Gateway / any) with priority fallback ---------- */
        function apCandidates() {
            const list = Object.entries(pxGws).map(([id, g]) => ({ id, ...g })).filter(g => g && g.enabled && (g.keySet || g.apiKey) && /^https?:\\/\\//i.test(g.baseUrl || '')).sort((a, b) => (Number(a.priority) || 100) - (Number(b.priority) || 100))
                .map(g => ({ id: g.id, name: g.name, min: Math.max(0.01, Number(g.minAmount) || 1), max: Number(g.maxAmount) || 50000 }));
            if (apPick) { const i = list.findIndex(x => x.id === apPick); if (i > 0) list.unshift(list.splice(i, 1)[0]); }
            return list;
        }
        function apMergeGateways() {
            const c = apCandidates();
            apCfg.enabled = c.length > 0;
            if (c.length) { apCfg.min = Math.min(...c.map(x => x.min)); apCfg.max = Math.max(...c.map(x => x.max)); }
        }
        window.apPickGw = (id) => { apPick = id; apPaintCfg(); };
        function dpPaintTabs() {
            const show = { upi: true, binance: dpMeth.binance !== false, bkash: dpMeth.bkash !== false };
            let cur = null;
            ['upi', 'binance', 'bkash'].forEach(x => { const b = document.getElementById('dpb-' + x), c = document.getElementById('dp-' + x); if (!b || !c) return; b.style.display = show[x] ? '' : 'none'; if (show[x] && b.classList.contains('on')) cur = x; if (!show[x]) c.style.display = 'none'; });
            if (!cur) dpTab('upi');
        }
        function apPaintCfg() {
            const a = document.getElementById('auto-pay-box'), m = document.getElementById('manual-pay-box'); if (!a || !m) return;
            const cl = apCandidates(), ml = document.getElementById('ap-method-list');
            if (ml) { const cur = (cl.find(g => g.id === apPick) || cl[0] || {}).id; ml.innerHTML = cl.map(g => \`<div class="ap-method\${g.id === cur ? ' sel' : ''}" onclick="apPickGw('\${apEsc(g.id)}')"><div class="tick"><i class="fas fa-check"></i></div><b>\${apEsc(g.name || 'UPI')}</b><span>\${cl.length > 1 ? (g.id === cur ? 'SELECTED' : 'TAP') : 'INR'}</span></div>\`).join(''); }
            dpPaintTabs();
            a.style.display = apCfg.enabled ? 'block' : 'none'; m.style.display = apCfg.enabled ? 'none' : 'block';
            const mn = document.getElementById('ap-min-txt'), mx = document.getElementById('ap-max-txt'); if (mn) mn.innerText = apMoney(apCfg.min); if (mx) mx.innerText = apMoney(apCfg.max);
            const inp = document.getElementById('ap-amount'); if (inp) { inp.min = apCfg.min; inp.max = apCfg.max; }
        }
        /* ---------- supplier mapping purchase (priority + automatic fallback) ---------- */
        async function pxLogOrder(p, plan, qty, total, extra) {
            try { await push(ref(db, 'orders'), Object.assign({ uid: currentUserId, username: userData.username || '', productKey: p.key, product: p.name, pid: (storeMetaCache[p.key] || {}).pid || '', duration: plan.days, planKey: plan.pk, qty, unitPrice: plan.price, total, status: 'delivered', source: 'web', ts: Date.now() }, extra || {})); } catch (e) {}
        }
        async function pxBuyViaMappings(p, plan, qty, totalCost, cands) {
            loader.classList.remove('hidden');
            let debited = false;
            const refund = (amt) => runTransaction(ref(db, \`users/\${currentUserId}/balance\`), (c) => Math.round(((Number(c) || 0) + amt) * 100) / 100);
            try {
                const d = await runTransaction(ref(db, \`users/\${currentUserId}/balance\`), (c) => { const cur = Number(c) || 0; if (cur < totalCost) return; return Math.round((cur - totalCost) * 100) / 100; });
                if (!d.committed) return showToast(\`Insufficient funds! Required: ₹\${totalCost.toFixed(2)}\`, 'error');
                debited = true;
                let keys = [], used = null, lastErr = 'Key nahi mili';
                for (const m of cands) {
                    const s = pxSups[m.supplierId];
                    try {
                        const headers = { 'Content-Type': 'application/x-www-form-urlencoded' }; if (s.masterKey) headers['x-master-key'] = s.masterKey;
                        const res = await supFetch(s.apiUrl, { method: 'POST', headers, body: new URLSearchParams({ api_key: s.apiKey, action: 'buy', product_id: String(m.supplierPid), duration: String(m.supplierDuration || plan.days), quantity: String(qty) }) });
                        const j = await res.json().catch(() => null);
                        const k = j && Array.isArray(j.keys) ? j.keys.filter(Boolean) : (j && j.key ? [j.key] : []);
                        if (k.length) { keys = k; used = m; break; }
                        lastErr = (j && (j.message || j.error)) || lastErr;
                    } catch (e) { lastErr = 'Supplier se connect nahi ho paya'; }
                    try { await push(ref(db, 'supplier_logs'), { supplierId: m.supplierId, ok: false, message: String(lastErr).slice(0, 200), productKey: p.key, ts: Date.now() }); } catch (e) {}
                }
                if (!keys.length) throw new Error(lastErr + ' - paise wapas');
                if (keys.length < qty) await refund((qty - keys.length) * plan.price);
                debited = false;
                const cost = (Number(used.cost) || 0) * keys.length;
                try {
                    const nowIso = new Date().toISOString();
                    for (const k of keys) await push(ref(db, \`users/\${currentUserId}/generatedKeys\`), { product: p.name, duration: plan.days, qty: 1, keyCode: String(k), timestamp: nowIso, source: 'stock', supplier: true, price: plan.price });
                    await push(ref(db, \`users/\${currentUserId}/transactions\`), { type: 'Generation', amount: plan.price * keys.length, description: \`Generated \${keys.length} Key for \${p.name}\`, date: new Date().toLocaleString(), ts: Date.now() });
                    await update(ref(db, \`users/\${currentUserId}\`), { keyCount: Object.keys(userData.generatedKeys || {}).length + keys.length });
                } catch (e) { alert('Keys save nahi hui, abhi copy kar lo:\\n' + keys.join('\\n')); }
                await pxLogOrder(p, plan, keys.length, plan.price * keys.length, { supplierId: used.supplierId, supplierPid: used.supplierPid, cost, profit: Math.round((plan.price * keys.length - cost) * 100) / 100 });
                try { await push(ref(db, 'supplier_logs'), { supplierId: used.supplierId, ok: true, message: \`\${keys.length} key delivered\`, productKey: p.key, ts: Date.now() }); } catch (e) {}
                payReferral(plan.price * keys.length); window.bkCloseBuy(); showToast('Keys generated successfully!'); switchTab('MyKeys');
            } catch (e) {
                if (debited) { try { await refund(totalCost); } catch (x) {} }
                showToast(e.message || 'Purchase failed, paise wapas', 'error');
            } finally { loader.classList.add('hidden'); }
        }

        /* ---------- wire everything up ---------- */
        const _pxSwitch = window.switchTab;
        window.switchTab = (t) => { _pxSwitch(t); if (t === 'Catalog') renderCatalog(); if (t === 'Premium') renderPremium(); if (t === 'ApiAccess') renderApi(); if (t === 'TelegramInfo') renderTg(); };
        const pxRerender = () => { renderCatalog(); renderPremium(); renderApi(); renderTg(); };
        const pxOnValue = onValue;
        function pxAttach() {
            if (pxAttached === currentUserId) return; pxAttached = currentUserId;
            const onValue = (r, f) => pxOnValue(r, f, () => {});
            onValue(ref(db, 'payment_settings'), s => { pxPay = s.val() || {}; });
            onValue(ref(db, 'branding'), s => { pxBrand = s.val() || {}; applyBranding(); });
            onValue(ref(db, 'announcements'), s => { pxAnns = s.val() || {}; renderAnnouncements(); });
            onValue(ref(db, 'payment_gateways'), s => { pxGws = s.val() || {}; apMergeGateways(); apPaintCfg(); if (apCfg.enabled && !window.__apRes) { window.__apRes = 1; apResume(); } });
            onValue(ref(db, 'site_settings/deposit_methods'), s => { dpMeth = s.val() || {}; dpPaintTabs(); });
            onValue(ref(db, 'suppliers'), s => { pxSups = s.val() || {}; renderCatalog(); });
            onValue(ref(db, 'pid_mappings'), s => { pxMaps = s.val() || {}; renderCatalog(); });
            onValue(ref(db, 'api_settings'), s => { pxApiCfg = s.val() || {}; renderApi(); });
            onValue(ref(db, 'site_settings/telegram'), s => { pxTg = s.val() || {}; renderTg(); });
            onValue(ref(db, 'site_settings/channel'), s => { pzChan = s.val() || {}; pzPaintChan(); });
            onValue(ref(db, \`api_clients/\${currentUserId}\`), s => { pxMyApi = s.val() || null; renderApi(); });
        }
        const pxInfoRow = (p) => { const m = storeMetaCache[p.key] || {}; const maint = !!productMaint[p.key]; return \`<div style="display:flex;gap:6px;flex-wrap:wrap;justify-content:center;margin:6px 0"><span class="px-pid">PID \${pxE(m.pid || '—')}</span><span class="px-badge info">\${pxE(String(m.category || p.game || p.tags[0] || 'GENERAL').toUpperCase())}</span><span class="px-badge \${maint ? 'warn' : 'ok'}">\${maint ? 'MAINTENANCE' : 'ACTIVE'}</span></div>\${m.description ? \`<div class="px-desc" style="text-align:center;padding:0 12px;margin-bottom:6px">\${pxE(m.description)}</div>\` : ''}\`; };

        /* ---------- v2 additions: video modal, deposit bonus, Google login, loader watchdog ---------- */
        window.pxPlayVideo = (u, title) => {
            u = String(u || ''); if (!/^https?:\\/\\//i.test(u)) return showToast('Video link sahi nahi hai', 'error');
            let yt = u.match(/(?:youtu\\.be\\/|youtube\\.com\\/(?:watch\\?v=|embed\\/|shorts\\/))([\\w-]{6,})/);
            const body = yt ? \`<div style="position:relative;padding-top:56.25%"><iframe src="https://www.youtube.com/embed/\${yt[1]}?autoplay=1" style="position:absolute;inset:0;width:100%;height:100%;border:0;border-radius:12px" allow="autoplay; encrypted-media; fullscreen" allowfullscreen></iframe></div>\`
                : (/\\.(mp4|webm|ogg|mov)(\\?|$)/i.test(u) || /firebasestorage|googleapis/i.test(u) ? \`<video src="\${pxE(u)}" controls autoplay playsinline style="width:100%;max-height:70vh;border-radius:12px;background:#000"></video>\` : \`<a class="px-btn" target="_blank" rel="noopener" href="\${pxE(u)}"><i class="fas fa-external-link-alt"></i> Video kholo</a>\`);
            pxModal(pxE(title || 'Video'), body);
        };
        window.bkVideo = (k) => { const p = getBkProducts().find(x => x.key === k); if (!p || !p.videoUrl) return showToast('Video admin ne abhi set nahi kiya', 'error'); pxPlayVideo(p.videoUrl, p.name); };
        window.pxGoogle = async () => {
            const btns = document.querySelectorAll('.px-google'); btns.forEach(b => b.disabled = true);
            try {
                const res = await signInWithPopup(getAuth(app), new GoogleAuthProvider());
                const email = String(res.user.email || '').trim().toLowerCase(); if (!email) throw new Error('Google email nahi mila');
                loader.classList.remove('hidden');
                const snap = await get(ref(db, 'users')); let uid = null, rec = null;
                if (snap.exists()) snap.forEach(c => { const d = c.val(); if (!uid && d.email && String(d.email).trim().toLowerCase() === email) { uid = c.key; rec = d; } });
                if (uid && rec.status === 'Banned') { showToast('Your account is suspended/banned!', 'error'); return; }
                if (!uid) {
                    let base = email.split('@')[0].toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 16) || 'user'; let name = base, n = 0;
                    const taken = (x) => { let t = false; if (snap.exists()) snap.forEach(c => { const d = c.val(); if (d.username && d.username.toLowerCase() === x) t = true; }); return t; };
                    while (taken(name)) name = base + (++n);
                    uid = 'UID-' + Math.floor(100000 + Math.random() * 900000) + '-' + name;
                    const rp = new Uint8Array(12); crypto.getRandomValues(rp);
                    await set(ref(db, \`users/\${uid}\`), { name: res.user.displayName || name, email, username: name, password: [...rp].map(b => b.toString(16).padStart(2, '0')).join(''), referredBy: localStorage.getItem('panel_ref') || '', joinedAt: Date.now(), balance: 0.00, keyCount: 0, role: 'User', status: 'Active', provider: 'google' });
                    apNotify('signup', uid);
                }
                localStorage.setItem('panel_uid', uid); initUserSession(uid); showToast('Google se login ho gaya!');
            } catch (e) {
                const c = e && e.code || '';
                showToast(c === 'auth/popup-closed-by-user' || c === 'auth/cancelled-popup-request' ? 'Google login cancel hua' : c === 'auth/unauthorized-domain' ? 'Is domain ko Firebase > Authentication > Settings > Authorized domains me add karo' : c === 'auth/operation-not-allowed' ? 'Firebase me Google sign-in enable karo (Authentication > Sign-in method)' : 'Google login nahi hua: ' + (e.message || c), 'error');
            } finally { loader.classList.add('hidden'); btns.forEach(b => b.disabled = false); }
        };


        /* ================= PLUS v3: channel links, premium profile / referral / API pages, dashboard stats ================= */
        const pzBase = ((document.querySelector('meta[name="api-base"]') || {}).content || '').replace(/\\/$/, '');
        const apNotify = (event, uid, via) => { try { fetch(pzBase + '/api/notify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ event, uid, via: via || '' }), keepalive: true }).catch(() => {}); } catch (e) {} };
        let pzChan = {}, pzLang = 'curl', pzTab = 'acc';
        const pzMoney = (n) => '₹' + (Number(n) || 0).toLocaleString('en-IN', { maximumFractionDigits: 2 });
        window.pzOpen = (k) => { const u = pzChan[k]; if (!/^https:\\/\\//i.test(u || '')) return showToast('Admin ne ye link abhi set nahi kiya', 'error'); window.open(u, '_blank', 'noopener'); };
        window.pzCopy = (t) => executeClipboardCopy(String(t));

        function pzPaintChan() {
            const has = (k) => /^https:\\/\\//i.test(pzChan[k] || '');
            let it = document.getElementById('menu-Channel');
            if (!it) { const after = document.getElementById('menu-TelegramInfo'); if (after) { it = document.createElement('div'); it.className = 'sidebar-item'; it.id = 'menu-Channel'; it.onclick = () => { pzOpen('channelUrl'); if (sidebar.classList.contains('active')) toggleSidebar(); }; it.innerHTML = '<i class="fab fa-telegram-plane"></i> Join Channel'; after.after(it); } }
            if (it) it.style.display = has('channelUrl') ? '' : 'none';
            let c = document.getElementById('pz-community');
            if (!c) { const anchor = document.getElementById('pz-stats'); if (anchor) { c = document.createElement('div'); c.id = 'pz-community'; anchor.after(c); } }
            if (c) c.innerHTML = (has('channelUrl') || has('siteUrl')) ? \`<div class="pz-card pz-comm"><div class="pz-comm-t"><i class="fas fa-bell"></i> Live Sales &amp; Deposit Alerts</div><div class="pz-muted">Hamare channel par har new deposit, key sale aur reseller ka live alert aata hai. Join karo, updates miss mat karo.</div><div class="pz-btnrow">\${has('channelUrl') ? '<button class="pz-btn tg" onclick="pzOpen(\\'channelUrl\\')"><i class="fab fa-telegram-plane"></i> Join Channel</button>' : ''}\${has('siteUrl') ? '<button class="pz-btn" onclick="pzOpen(\\'siteUrl\\')"><i class="fas fa-globe"></i> Visit Website</button>' : ''}</div></div>\` : '';
        }
        function pzStatsHtml() {
            const tx = Object.values(userData.transactions || {}); let dep = 0, spent = 0, orders = 0;
            tx.forEach(t => { const a = Math.abs(Number(t.amount) || 0); if (t.type === 'Deposit' || t.type === 'Bonus') dep += a; else if (t.type === 'Generation' || t.type === 'API Purchase') { spent += a; orders++; } });
            const keys = Object.values(userData.generatedKeys || {}).length; const bal = Number(userData.balance) || 0;
            const cell = (i, v, l, c) => \`<div class="pz-st" style="--c:\${c}"><i class="fas \${i}"></i><b>\${v}</b><span>\${l}</span></div>\`;
            return cell('fa-arrow-down', pzMoney(dep), 'Total Deposited', '#2bff5a') + cell('fa-bag-shopping', pzMoney(spent), 'Total Spent', '#ffb020') + cell('fa-key', keys, 'Keys Owned', '#00e5ff') + cell('fa-receipt', orders, 'Orders', '#b516ff')
                + (bal < 10 && currentUserId ? \`<div class="pz-low" onclick="switchTab('AddFunds')"><i class="fas fa-triangle-exclamation"></i> Balance kam hai (\${pzMoney(bal)}) — Deposit karo <b>&rsaquo;</b></div>\` : '');
        }
        let pzSig = '';
        function pzPaintStats() {
            if (!currentUserId) return; let box = document.getElementById('pz-stats');
            if (!box) { const a = document.getElementById('main-balance-card'); if (!a) return; box = document.createElement('div'); box.id = 'pz-stats'; box.className = 'pz-stats'; a.after(box); pzPaintChan(); }
            const sig = [userData.balance, Object.keys(userData.transactions || {}).length, Object.keys(userData.generatedKeys || {}).length].join('|');
            if (sig !== pzSig) { pzSig = sig; box.innerHTML = pzStatsHtml(); }
        }
        setInterval(() => { try { pzPaintStats(); } catch (e) {} }, 1500);

        /* ----- profile: tabs (Account / Password / API) ----- */
        function pzBuildProfile() {
            const v = document.getElementById('view-Profile'); if (!v || v.dataset.pz) return; v.dataset.pz = 1;
            const eye = (id) => \`<button type="button" class="pz-eye" onclick="pzEye('\${id}',this)"><i class="fas fa-eye"></i></button>\`;
            v.innerHTML = \`<div class="panel-heading">Account, Password &amp; API</div>
            <div class="pz-tabs"><button class="on" data-t="acc" onclick="pzProf('acc')"><i class="fas fa-user"></i> Account</button><button data-t="pw" onclick="pzProf('pw')"><i class="fas fa-lock"></i> Password</button><button data-t="api" onclick="pzProf('api')"><i class="fas fa-code"></i> API</button></div>
            <div id="pzp-acc" class="pz-pane"><div class="pz-card"><div class="pz-prof"><div class="pz-av"><i class="fas fa-user-astronaut"></i></div><div><div class="pz-muted">Username</div><input id="profile-username" readonly class="pz-ro"></div></div>
              <div class="pz-grid2"><div><div class="pz-muted">Role Access</div><input id="profile-role" readonly class="pz-ro" style="color:var(--neon-cyan);font-weight:800"></div><div><div class="pz-muted">Current Balance</div><input id="profile-balance" readonly class="pz-ro" style="color:var(--success);font-weight:800"></div></div>
              <div class="pz-btnrow"><button class="pz-btn" onclick="switchTab('AddFunds')"><i class="fas fa-wallet"></i> Add Funds</button><button class="pz-btn ghost" onclick="pzCopy(currentUidForCopy())"><i class="fas fa-copy"></i> Copy User ID</button></div></div></div>
            <div id="pzp-pw" class="pz-pane" style="display:none"><div class="pz-card"><div class="pz-ct"><i class="fas fa-shield-halved"></i> Change Password</div>
              <div class="pz-fld"><label>Current password</label><div class="pz-pwrow"><input type="password" id="pw-old" autocomplete="current-password" placeholder="••••••••">\${eye('pw-old')}</div></div>
              <div class="pz-fld"><label>New password (min 6)</label><div class="pz-pwrow"><input type="password" id="pw-new" autocomplete="new-password" placeholder="••••••••" oninput="pzStrength(this.value)">\${eye('pw-new')}</div><div class="pz-meter"><i id="pz-meter-i"></i></div><div class="pz-muted" id="pz-meter-t">Strength</div></div>
              <div class="pz-fld"><label>Confirm new password</label><div class="pz-pwrow"><input type="password" id="pw-new2" autocomplete="new-password" placeholder="••••••••">\${eye('pw-new2')}</div></div>
              <button class="pz-btn full" onclick="changePassword()"><i class="fas fa-key"></i> Update Password</button></div></div>
            <div id="pzp-api" class="pz-pane" style="display:none"><div class="pz-card"><div class="pz-ct"><i class="fas fa-code"></i> Reseller API</div><div class="pz-muted">API key, base URL aur code examples ek hi jagah. Sirf Reseller ke liye.</div><div class="pz-btnrow"><button class="pz-btn" onclick="switchTab('ApiAccess')"><i class="fas fa-arrow-up-right-from-square"></i> Open API Dashboard</button><button class="pz-btn ghost" onclick="switchTab('Premium')"><i class="fas fa-crown"></i> Premium Plans</button></div></div></div>
            <button id="btn-update-security" hidden></button>\`;
        }
        window.currentUidForCopy = () => currentUserId || '';
        window.pzProf = (t) => { pzTab = t; document.querySelectorAll('#view-Profile .pz-tabs button').forEach(b => b.classList.toggle('on', b.dataset.t === t)); ['acc', 'pw', 'api'].forEach(k => { const e = document.getElementById('pzp-' + k); if (e) e.style.display = k === t ? '' : 'none'; }); };
        window.pzEye = (id, b) => { const i = document.getElementById(id); if (!i) return; const show = i.type === 'password'; i.type = show ? 'text' : 'password'; b.innerHTML = \`<i class="fas \${show ? 'fa-eye-slash' : 'fa-eye'}"></i>\`; };
        window.pzStrength = (p) => { let s = 0; if (p.length >= 6) s++; if (p.length >= 10) s++; if (/[A-Z]/.test(p) && /[a-z]/.test(p)) s++; if (/\\d/.test(p)) s++; if (/[^A-Za-z0-9]/.test(p)) s++; const i = document.getElementById('pz-meter-i'), t = document.getElementById('pz-meter-t'); if (!i) return; i.style.width = (s * 20) + '%'; i.style.background = ['#ff3b3b', '#ff3b3b', '#ffb020', '#ffe600', '#2bff5a', '#2bff5a'][s]; t.innerText = p ? ['Very weak', 'Weak', 'Okay', 'Good', 'Strong', 'Excellent'][s] : 'Strength'; };

        /* ----- referral page ----- */
        function pzBuildRefer() {
            const v = document.getElementById('view-Refer'); if (!v || v.dataset.pz) return; v.dataset.pz = 1;
            v.innerHTML = \`<div class="panel-heading">Refer &amp; Earn</div>
            <div class="pz-hero"><div class="pz-hero-i"><i class="fas fa-gift"></i></div><div><div class="pz-hero-t">Har key par <b id="rf-pct">1</b>% instant commission</div><div class="pz-muted">Link share karo. Jo bhi is link se register karke khareedega, commission seedha aapke wallet me.</div></div></div>
            <div class="pz-card"><div class="pz-ct"><i class="fas fa-link"></i> Your referral link</div><div class="pz-copyrow"><input type="text" id="rf-link" readonly><button class="pz-btn" onclick="copyRefLink()"><i class="fas fa-copy"></i> Copy</button></div>
              <div class="pz-btnrow"><button class="pz-btn wa" onclick="pzShare('wa')"><i class="fab fa-whatsapp"></i> WhatsApp</button><button class="pz-btn tg" onclick="pzShare('tg')"><i class="fab fa-telegram-plane"></i> Telegram</button><button class="pz-btn ghost" onclick="pzShare('native')"><i class="fas fa-share-nodes"></i> Share</button></div></div>
            <div class="pz-stats" id="pz-rf-stats"></div>\`;
        }
        window.pzShare = (w) => { const link = (document.getElementById('rf-link') || {}).value || ''; const txt = \`Best premium panel store! Instant keys, low price. Join with my link: \${link}\`;
            if (w === 'wa') window.open('https://wa.me/?text=' + encodeURIComponent(txt), '_blank', 'noopener'); else if (w === 'tg') window.open('https://t.me/share/url?url=' + encodeURIComponent(link) + '&text=' + encodeURIComponent('Best premium panel store! Instant keys, low price.'), '_blank', 'noopener');
            else if (navigator.share) navigator.share({ title: '𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩', text: txt, url: link }).catch(() => {}); else pzCopy(link); };
        function pzPaintRefer() {
            const b = document.getElementById('pz-rf-stats'); if (!b || !currentUserId) return;
            const mine = Object.values(allUsers).filter(u => u && u.referredBy === currentUserId);
            const earned = Object.values(userData.transactions || {}).filter(t => t.type === 'Commission').reduce((s, t) => s + (Number(t.amount) || 0), 0);
            const target = Number(siteLinks.refTarget) || 30; const cell = (i, v, l, c) => \`<div class="pz-st" style="--c:\${c}"><i class="fas \${i}"></i><b>\${v}</b><span>\${l}</span></div>\`;
            b.innerHTML = cell('fa-users', mine.length, 'Referrals', '#00e5ff') + cell('fa-crown', mine.filter(u => u.role === 'Reseller').length, 'Resellers', '#b516ff') + cell('fa-coins', pzMoney(earned), 'Commission Earned', '#2bff5a')
                + \`<div class="pz-prog"><div class="pz-prog-h"><span>Free Reseller progress</span><b>\${Math.min(mine.length, target)} / \${target}</b></div><div class="pz-meter"><i style="width:\${Math.min(100, mine.length / target * 100)}%;background:linear-gradient(90deg,#00e5ff,#b516ff)"></i></div></div>\`;
        }

        /* ----- API page: base URL, endpoints, code tabs ----- */
        function pzApiDocs(base) {
            const b = base || 'https://YOUR-API-SERVER'; const H = 'YOUR_API_KEY';
            const code = {
                curl: \`curl -X POST "\${b}/api/v1/order" \\\\\\n  -H "Authorization: Bearer \${H}" \\\\\\n  -H "Content-Type: application/json" \\\\\\n  -d '{"pid":"151","duration":"1 HOUR","quantity":1}'\`,
                python: \`import requests\\n\\nr = requests.post("\${b}/api/v1/order",\\n    headers={"Authorization": "Bearer \${H}"},\\n    json={"pid": "151", "duration": "1 HOUR", "quantity": 1})\\nprint(r.json())\`,
                js: \`const res = await fetch("\${b}/api/v1/order", {\\n  method: "POST",\\n  headers: { "Authorization": "Bearer \${H}", "Content-Type": "application/json" },\\n  body: JSON.stringify({ pid: "151", duration: "1 HOUR", quantity: 1 })\\n});\\nconsole.log(await res.json());\`,
                php: \`<?php\\n$ch = curl_init("\${b}/api/v1/order");\\ncurl_setopt_array($ch, [\\n  CURLOPT_RETURNTRANSFER => true, CURLOPT_POST => true,\\n  CURLOPT_HTTPHEADER => ["Authorization: Bearer \${H}", "Content-Type: application/json"],\\n  CURLOPT_POSTFIELDS => json_encode(["pid" => "151", "duration" => "1 HOUR", "quantity" => 1]),\\n]);\\necho curl_exec($ch);\`
            };
            window.__pzCode = code;
            const eps = [['GET', '/api/v1/products', 'Product list + prices'], ['GET', '/api/v1/balance', 'Wallet balance'], ['POST', '/api/v1/order', 'Create order (buy keys)'], ['GET', '/api/v1/order/{order_id}', 'Single order status'], ['GET', '/api/v1/orders', 'All API orders']];
            return \`<div class="pz-card"><div class="pz-ct"><i class="fas fa-server"></i> API Base URL</div><div class="pz-copyrow"><input readonly value="\${pxE(b)}" id="pz-baseurl"><button class="pz-btn" onclick="pzCopy('\${pxE(b)}')"><i class="fas fa-copy"></i> Copy</button></div></div>
            <div class="pz-card"><div class="pz-ct"><i class="fas fa-route"></i> Endpoints</div>\${eps.map(e => \`<div class="pz-ep"><span class="pz-m \${e[0]}">\${e[0]}</span><code>\${pxE(e[1])}</code><small>\${pxE(e[2])}</small><button class="pz-mini" onclick="pzCopy('\${pxE(b + e[1])}')" title="Copy URL"><i class="fas fa-copy"></i></button></div>\`).join('')}</div>
            <div class="pz-card"><div class="pz-ct"><i class="fas fa-terminal"></i> Code example</div><div class="pz-tabs sm">\${[['curl', 'cURL'], ['python', 'Python'], ['js', 'JavaScript'], ['php', 'PHP']].map(([k, l]) => \`<button class="\${pzLang === k ? 'on' : ''}" onclick="pzSetLang('\${k}')">\${l}</button>\`).join('')}</div><div class="px-code" style="position:relative">\${pxE(code[pzLang])}</div><div class="pz-btnrow"><button class="pz-btn" onclick="pzCopy(window.__pzCode[pzLang])"><i class="fas fa-copy"></i> Copy code</button></div></div>\`;
        }
        window.pzSetLang = (k) => { pzLang = k; renderApi(); };

        /* ----- my keys: hide / reveal ----- */
        let pzKeysHidden = false;
        window.pzToggleKeys = () => { pzKeysHidden = !pzKeysHidden; const t = document.getElementById('my-keys-list-target'); if (t) t.classList.toggle('pz-keys-hidden', pzKeysHidden); const b = document.getElementById('pz-keyeye'); if (b) b.innerHTML = pzKeysHidden ? '<i class="fas fa-eye"></i> Show keys' : '<i class="fas fa-eye-slash"></i> Hide keys'; };
        window.pzCopyAllKeys = () => { const k = Object.values(userData.generatedKeys || {}).filter(x => x && x.source === 'stock').map(x => \`\${x.product} | \${x.duration} | \${x.keyCode}\`); if (!k.length) return showToast('Koi key nahi hai', 'error'); pzCopy(k.join('\\n')); };
        window.pzExportKeys = () => { const k = Object.values(userData.generatedKeys || {}).filter(x => x && x.source === 'stock'); if (!k.length) return showToast('Koi key nahi hai', 'error'); const csv = [['product', 'duration', 'key', 'date'], ...k.map(x => [x.product, x.duration, x.keyCode, x.timestamp])].map(r => r.map(c => '"' + String(c ?? '').replace(/"/g, '""') + '"').join(',')).join('\\n'); const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' })); a.download = 'my-keys.csv'; a.click(); };
        function pzBuildKeysTools() { const t = document.querySelector('#view-MyKeys .mk-tools'); if (!t || t.dataset.pz) return; t.dataset.pz = 1; const d = document.createElement('div'); d.className = 'pz-btnrow'; d.style.margin = '0 0 12px'; d.innerHTML = '<button class="pz-btn ghost" id="pz-keyeye" onclick="pzToggleKeys()"><i class="fas fa-eye-slash"></i> Hide keys</button><button class="pz-btn ghost" onclick="pzCopyAllKeys()"><i class="fas fa-copy"></i> Copy all</button><button class="pz-btn ghost" onclick="pzExportKeys()"><i class="fas fa-file-csv"></i> Export CSV</button>'; t.after(d); }

        pzBuildProfile(); pzBuildRefer(); pzBuildKeysTools();

/* ================= ARYAN v3 ROYAL — features (user panel) ================= */
const v3q = (s, r) => (r || document).querySelector(s);
const v3rup = (n) => Math.round(n * 100) / 100;
const v3ts = (t) => Number(t.ts) || (t.date ? Date.parse(t.date) : 0) || 0;
const v3Links = () => siteLinks || {};

/* ---------- generic bottom sheet ---------- */
window.v3Sheet = (html) => { v3CloseSheet(); const o = document.createElement('div'); o.className = 'v3-sheet-ov'; o.id = 'v3-sheet'; o.innerHTML = '<div class="v3-sheet">' + html + '</div>'; o.addEventListener('click', e => { if (e.target === o) v3CloseSheet(); }); document.body.appendChild(o); return o; };
window.v3CloseSheet = () => { const o = document.getElementById('v3-sheet'); if (o) o.remove(); };

/* ---------- instant top-up (REAL: uses the existing /api/pay/create flow) ---------- */
window.v3QuickPay = (amt) => {
  amt = Math.round(Number(amt) * 100) / 100;
  if (!amt || amt <= 0) return showToast('Amount daalo', 'error');
  v3CloseSheet();
  if (!apCfg.enabled) { switchTab('AddFunds'); return showToast('Auto UPI abhi ON nahi hai. Manual deposit / Support use karo', 'error'); }
  if (amt < apCfg.min) return showToast('Minimum deposit ₹' + apMoney(apCfg.min) + ' hai', 'error');
  document.getElementById('ap-amount').value = amt;
  window.apStartPayment();
};
window.v3CustomPay = (id) => v3QuickPay(parseFloat((document.getElementById(id) || {}).value));

/* ---------- low balance -> direct payment ---------- */
window.v3Short = (need, total) => {
  const pay = Math.max(20, Math.ceil(need));
  v3Sheet(\`<h3><i class="fas fa-wallet" style="color:var(--v3-a)"></i> Balance kam hai</h3>
    <p>Is order ke liye ₹\${total.toFixed(2)} chahiye. Aapke wallet me ₹\${(total - need).toFixed(2)} hai — ₹\${need.toFixed(2)} kam.</p>
    <button class="v3-btn block" onclick="v3QuickPay(\${pay})"><i class="fas fa-bolt"></i> PAY ₹\${pay} NOW (UPI)</button>
    <div class="v3-row" style="margin-top:10px"><button class="v3-btn ghost" style="flex:1" onclick="v3CloseSheet();switchTab('AddFunds')">Other amount</button><button class="v3-btn ghost" style="flex:1" onclick="v3CloseSheet()">Cancel</button></div>\`);
};
function v3ShortBar(p, pl) {
  const m = document.getElementById('bk-modal'); if (!m) return;
  let bar = document.getElementById('v3-short'); const btn = document.getElementById('bk-confirm');
  if (!bar) { bar = document.createElement('div'); bar.id = 'v3-short'; btn.parentNode.insertBefore(bar, btn); }
  const total = (pl ? pl.price : 0) * bkQty, bal = parseFloat(userData.balance || 0), need = v3rup(total - bal);
  if (need > 0 && pl) { const pay = Math.max(20, Math.ceil(need)); bar.innerHTML = \`<div class="v3-low show" style="margin:10px 0"><div><b>₹\${need.toFixed(2)} kam hai</b><span>Seedha neeche se pay karo</span></div><button class="v3-btn sm" onclick="v3QuickPay(\${pay})">PAY ₹\${pay}</button></div>\`; }
  else bar.innerHTML = '';
}

/* ---------- rank / activity maths (all from the user's own real records) ---------- */
function v3Stats() {
  const tx = Object.values(userData.transactions || {}).filter(Boolean);
  const dep = tx.filter(t => t.type === 'Deposit').reduce((a, t) => a + (Number(t.amount) || 0), 0);
  const spent = tx.filter(t => t.type === 'Generation').reduce((a, t) => a + (Number(t.amount) || 0), 0);
  return { tx, dep, spent };
}
const V3_RANKS = [['Bronze', 0, '#cd8b4a'], ['Silver', 500, '#c9d1dc'], ['Gold', 2000, '#ffb23e'], ['Platinum', 5000, '#7be9ff'], ['Royal', 15000, '#ff7ad9']];
function v3RankOf(spent) { let i = 0; V3_RANKS.forEach((r, k) => { if (spent >= r[1]) i = k; }); return i; }

/* ---------- dashboard blocks ---------- */
function v3BuildDash() {
  const dash = document.getElementById('view-Dashboard'); if (!dash || document.getElementById('v3-dash')) return;
  const after = document.getElementById('main-balance-card');
  const box = document.createElement('div'); box.id = 'v3-dash';
  box.innerHTML = \`
  <div class="v3-low" id="v3-lowbar"><div><b>Balance kam hai</b><span>₹20 se instant top-up karo</span></div><button class="v3-btn sm" onclick="v3QuickPay(20)"><i class="fas fa-bolt"></i> PAY ₹20</button></div>
  <div class="v3-top"><div class="v3-topup"><h4><i class="fas fa-bolt" style="color:var(--v3-a)"></i> Instant Top-up</h4><p>UPI se paisa turant wallet me. Koi wait nahi.</p>
    <div class="v3-amts"><button onclick="v3QuickPay(20)">₹20</button><button onclick="v3QuickPay(50)">₹50</button><button class="hot" onclick="v3QuickPay(100)">₹100</button><button onclick="v3QuickPay(200)">₹200</button></div>
    <div class="v3-custom"><input id="v3-dash-amt" type="number" inputmode="decimal" placeholder="Custom amount" min="1"><button class="v3-btn" onclick="v3CustomPay('v3-dash-amt')"><i class="fas fa-plus"></i> ADD</button></div></div></div>
  <div class="v3-acts v3-wrap">
    <div class="v3-act" style="--c:#ffb23e" onclick="switchTab('BuyKeys')"><i class="fas fa-cart-shopping"></i>Buy Keys</div>
    <div class="v3-act" style="--c:#18d8a2" onclick="switchTab('MyKeys')"><i class="fas fa-key"></i>My Keys</div>
    <div class="v3-act" style="--c:#7be9ff" onclick="switchTab('ApiAccess')"><i class="fas fa-code"></i>API</div>
    <div class="v3-act" style="--c:#ff7ad9" onclick="switchTab('Support')"><i class="fas fa-headset"></i>Help</div>
  </div>
  <div class="v3-wrap v3-rank" id="v3-rank"></div>
  <div class="v3-two v3-wrap"><div class="v3-card"><h4><i class="fas fa-chart-simple" style="color:var(--v3-a)"></i> Last 7 days — keys</h4><div class="v3-chart" id="v3-chart"></div></div>
  <div class="v3-card"><h4><i class="fas fa-bolt" style="color:var(--v3-jade)"></i> Recent activity</h4><div class="v3-feed" id="v3-feed"></div></div></div>\`;
  after.parentNode.insertBefore(box, after.nextSibling);
}
function v3RenderDash() {
  v3BuildDash();
  const bal = parseFloat(userData.balance || 0), low = document.getElementById('v3-lowbar'); if (low) low.classList.toggle('show', bal < 20);
  const { tx, dep, spent } = v3Stats();
  const ri = v3RankOf(spent), nx = V3_RANKS[ri + 1], r = V3_RANKS[ri], rk = document.getElementById('v3-rank');
  if (rk) rk.innerHTML = \`<div class="v3-rank-h"><div><small>Your rank</small><br><b style="color:\${r[2]}"><i class="fas fa-medal"></i> \${r[0]}</b></div><div style="text-align:right"><small>Total spent</small><br><b>\${pxMoney(spent)}</b></div></div>
    <div class="v3-bar"><i style="width:\${nx ? Math.min(100, Math.round((spent - r[1]) / (nx[1] - r[1]) * 100)) : 100}%"></i></div>
    <small style="color:var(--v3-mut);font-size:11px;display:block;margin-top:8px">\${nx ? pxMoney(nx[1] - spent) + ' aur kharcho aur ' + nx[0] + ' unlock karo' : 'Top rank unlocked — aap Royal ho 👑'} • Deposited \${pxMoney(dep)}</small>\`;
  const days = [...Array(7)].map((_, i) => { const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() - (6 - i)); return d; });
  const cnt = days.map(() => 0);
  Object.values(userData.generatedKeys || {}).filter(Boolean).forEach(k => { const t = Date.parse(k.timestamp) || Number(k.ts) || 0; days.forEach((d, i) => { if (t >= d.getTime() && t < d.getTime() + 864e5) cnt[i]++; }); });
  const mx = Math.max(1, ...cnt), ch = document.getElementById('v3-chart');
  if (ch) ch.innerHTML = days.map((d, i) => \`<div><i style="height:\${Math.max(4, cnt[i] / mx * 70)}px"></i>\${cnt[i] || ''}<br>\${'SMTWTFS'[d.getDay()]}</div>\`).join('');
  const feed = document.getElementById('v3-feed');
  if (feed) { const last = tx.sort((a, b) => v3ts(b) - v3ts(a)).slice(0, 5); feed.innerHTML = last.length ? last.map(t => { const plus = t.type === 'Deposit' || t.type === 'Commission' || t.type === 'Transfer In' || t.type === 'Refund'; return \`<div><span>\${escH(t.type)}<small>\${escH(String(t.description || '').slice(0, 38))}</small></span><span class="\${plus ? 'v3-pos' : 'v3-neg'}">\${plus ? '+' : '−'}\${pxMoney(t.amount)}</span></div>\`; }).join('') : '<div style="color:var(--v3-mut)">Abhi koi activity nahi. Pehla top-up karo!</div>'; }
}

/* ---------- Deposit tab: quick amounts + recent deposits ---------- */
function v3BuildDeposit() {
  const v = document.getElementById('view-AddFunds'); if (!v || document.getElementById('v3-dep')) return;
  const h = v.querySelector('.panel-heading');
  const d = document.createElement('div'); d.id = 'v3-dep'; d.className = 'v3-wrap';
  d.innerHTML = \`<div class="v3-topup"><h4><i class="fas fa-bolt" style="color:var(--v3-a)"></i> Quick Deposit</h4><p>Amount chuno — seedha payment screen khulegi.</p>
    <div class="v3-amts" style="grid-template-columns:repeat(3,1fr)"><button onclick="v3QuickPay(20)">₹20</button><button onclick="v3QuickPay(50)">₹50</button><button class="hot" onclick="v3QuickPay(100)">₹100</button><button onclick="v3QuickPay(200)">₹200</button><button onclick="v3QuickPay(500)">₹500</button><button onclick="v3QuickPay(1000)">₹1000</button></div></div>
    <div class="v3-card" style="margin-top:12px"><h4><i class="fas fa-clock-rotate-left" style="color:var(--v3-jade)"></i> Recent deposits</h4><div class="v3-feed" id="v3-deplist"></div></div>\`;
  h.parentNode.insertBefore(d, h.nextSibling);
}
function v3RenderDeposit() {
  v3BuildDeposit(); const l = document.getElementById('v3-deplist'); if (!l) return;
  const dp = Object.values(userData.transactions || {}).filter(t => t && t.type === 'Deposit').sort((a, b) => v3ts(b) - v3ts(a)).slice(0, 6);
  l.innerHTML = dp.length ? dp.map(t => \`<div><span>\${escH(String(t.description || 'Deposit').slice(0, 34))}<small>\${t.date ? escH(t.date) : ''}</small></span><span class="v3-pos">+\${pxMoney(t.amount)}</span></div>\`).join('') : '<div style="color:var(--v3-mut)">Abhi koi deposit nahi.</div>';
}

/* ---------- Support hub (links come from Admin > Site Links) ---------- */
const V3_CH = [['telegramUrl', 'fab fa-telegram-plane', '#2aa7ff', 'Telegram', 'Fast support & updates'], ['whatsappUrl', 'fab fa-whatsapp', '#3de57f', 'WhatsApp', 'Chat with us'], ['youtubeUrl', 'fab fa-youtube', '#ff4d4d', 'YouTube', 'Tutorials & videos'], ['instagramUrl', 'fab fa-instagram', '#ff7ad9', 'Instagram', 'Follow for offers'], ['discordUrl', 'fab fa-discord', '#8b9bff', 'Discord', 'Join community'], ['joinUrl', 'fas fa-bullhorn', '#ffb23e', 'Update Group', 'Never miss updates'], ['howToBuyUrl', 'fas fa-circle-play', '#18d8a2', 'How to Buy', 'Video guide'], ['supportEmail', 'fas fa-envelope', '#7be9ff', 'Email', 'Write to support']];
window.v3Ch = (k) => { const u = v3Links()[k]; if (!u) return showToast('Admin ne ye link abhi set nahi kiya', 'error'); window.open(k === 'supportEmail' ? 'mailto:' + u : u, '_blank'); };
window.v3Tpl = (s, m) => { document.getElementById('tk-subject').value = s; document.getElementById('tk-msg').value = m; document.getElementById('tk-msg').focus(); };
const V3_FAQ = [['Deposit kitni der me aata hai?', 'UPI auto-deposit payment confirm hote hi wallet me aa jata hai. Agar 5 min baad bhi na aaye to Support Ticket me payment ka UTR/Order ID bhejo.'], ['Key kaise milti hai?', 'Buy Keys se product + duration chuno. Key turant My Keys me dikhti hai, aur copy/export ka option wahi hai.'], ['Reseller kaise bane?', 'Wallet me admin dwara set minimum balance rakho — dashboard par BECOME A PRO RESELLER button aa jayega. Ya referral target pura karo.'], ['API kaise use karu?', 'API / Reseller Access me apni key generate karo. Wahi docs aur code samples diye gaye hain.'], ['Refund milta hai?', 'Galat/non-working key ho to ticket kholo — product aur key ke saath. Verify hone par balance wapas hota hai.']];
function v3BuildSupport() {
  const v = document.getElementById('view-Support'); if (!v) return;
  let hub = document.getElementById('v3-sup'); if (!hub) { hub = document.createElement('div'); hub.id = 'v3-sup'; const h = v.querySelector('.panel-heading'); h.textContent = 'Support Hub'; h.parentNode.insertBefore(hub, h.nextSibling); }
  const L = v3Links(), on = V3_CH.filter(c => L[c[0]]);
  hub.innerHTML = \`<div class="v3-chs">\${on.map(c => \`<button class="v3-ch" style="--c:\${c[2]}" onclick="v3Ch('\${c[0]}')"><i class="\${c[1]}"></i><b>\${c[3]}</b><small>\${c[4]}</small></button>\`).join('') || '<div class="v3-card" style="grid-column:1/-1;color:var(--v3-mut);font-size:13px">Support channels admin ke set karte hi yahan dikhenge. Tab tak neeche ticket bhejo.</div>'}</div>
  \${L.supportHours ? \`<div class="v3-card" style="margin:12px 0;font-size:13px"><i class="fas fa-clock" style="color:var(--v3-a)"></i> \${escH(L.supportHours)}</div>\` : ''}
  <div class="v3-wrap v3-faq"><h4 class="v3-h" style="margin-bottom:10px">Quick answers</h4>\${V3_FAQ.map(f => \`<details><summary>\${f[0]}</summary><p>\${f[1]}</p></details>\`).join('')}</div>
  <div class="v3-wrap"><h4 class="v3-h" style="margin-bottom:8px">Open a ticket</h4><div class="v3-chips">
    <button onclick="v3Tpl('Payment credit nahi hua','Order ID / UTR:\\\\nAmount:\\\\nTime:')">Payment issue</button><button onclick="v3Tpl('Key kaam nahi kar rahi','Product:\\\\nKey:\\\\nError:')">Key issue</button><button onclick="v3Tpl('Reseller upgrade','Mera username:\\\\nProblem:')">Reseller</button><button onclick="v3Tpl('API help','Endpoint:\\\\nError:')">API help</button></div></div>\`;
  const wa = document.getElementById('v3-wa'); if (wa) wa.style.display = (L.whatsappUrl && /^https?:/i.test(L.whatsappUrl)) ? 'grid' : 'none';
}

/* ---------- My Resellers network (balance transfer is REAL: moves wallet money atomically) ---------- */
function v3Net() { return Object.entries(allUsers).filter(([id, u]) => u && u.referredBy === currentUserId); }
window.v3RF = (f) => { v3RF = f; renderMyResellers(); };
window.v3Find = (v) => { v3Find = v.trim().toLowerCase(); renderMyResellers(); const i = document.getElementById('v3-find'); if (i) { i.focus(); i.setSelectionRange(v.length, v.length); } };
window.v3TransferAsk = (id) => {
  const u = allUsers[id]; if (!u) return;
  if (userData.role !== 'Reseller') return showToast('Balance transfer sirf Resellers ke liye hai', 'error');
  v3Sheet(\`<h3>Add balance to @\${escH(u.username)}</h3><p>Aapke wallet (₹\${parseFloat(userData.balance || 0).toFixed(2)}) se unke wallet me turant jayega.</p>
    <div class="v3-amts"><button onclick="document.getElementById('v3-tr').value=10">₹10</button><button onclick="document.getElementById('v3-tr').value=20">₹20</button><button onclick="document.getElementById('v3-tr').value=50">₹50</button><button onclick="document.getElementById('v3-tr').value=100">₹100</button></div>
    <input id="v3-tr" type="number" inputmode="decimal" placeholder="Amount"><button class="v3-btn block" id="v3-tr-go" onclick="v3Transfer('\${escH(id)}')"><i class="fas fa-paper-plane"></i> SEND BALANCE</button>\`);
};
window.v3Transfer = async (id) => {
  const amt = v3rup(parseFloat(document.getElementById('v3-tr').value)); const u = allUsers[id];
  if (!u || u.referredBy !== currentUserId) return showToast('Sirf apne network ke user ko', 'error');
  if (!amt || amt < 1 || amt > 50000) return showToast('Amount ₹1 se ₹50,000 ke beech ho', 'error');
  if (userData.status === 'Banned') return showToast('Account suspended hai', 'error');
  const btn = document.getElementById('v3-tr-go'); btn.disabled = true;
  const meRef = ref(db, \`users/\${currentUserId}/balance\`), toRef = ref(db, \`users/\${id}/balance\`);
  try {
    const d = await runTransaction(meRef, c => { const cur = Number(c) || 0; if (cur < amt) return; return v3rup(cur - amt); });
    if (!d.committed) { btn.disabled = false; return showToast('Aapke wallet me itna balance nahi hai', 'error'); }
    try { await runTransaction(toRef, c => v3rup((Number(c) || 0) + amt)); }
    catch (e) { await runTransaction(meRef, c => v3rup((Number(c) || 0) + amt)); throw e; }
    const nowIso = new Date().toISOString(), date = new Date().toLocaleString('en-IN');
    push(ref(db, \`users/\${currentUserId}/transactions\`), { type: 'Transfer Out', amount: amt, description: \`Balance sent to @\${u.username}\`, ts: Date.now(), date });
    push(ref(db, \`users/\${id}/transactions\`), { type: 'Transfer In', amount: amt, description: \`Balance received from @\${userData.username}\`, ts: Date.now(), date });
    v3CloseSheet(); showToast(\`₹\${amt.toFixed(2)} @\${u.username} ko bhej diya ✅\`);
  } catch (e) { btn.disabled = false; showToast('Transfer fail hua, balance safe hai', 'error'); }
};
window.v3CopyU = (n) => executeClipboardCopy(String(n));
function v3RenderNet() {
  const box = document.getElementById('mr-list'); if (!box || !currentUserId) return;
  const all = v3Net(), res = all.filter(([, u]) => u.role === 'Reseller'), netBal = all.reduce((a, [, u]) => a + (parseFloat(u.balance) || 0), 0);
  document.getElementById('mr-users').innerText = all.length; document.getElementById('mr-res').innerText = res.length; document.getElementById('mr-min').innerText = rsCfg.minBalance;
  let list = all.filter(([, u]) => (v3RF === 'all' || (v3RF === 'res' ? u.role === 'Reseller' : u.role !== 'Reseller')) && (!v3Find || String(u.username).toLowerCase().includes(v3Find)));
  list.sort((a, b) => (parseFloat(b[1].balance) || 0) - (parseFloat(a[1].balance) || 0));
  const chip = (k, t) => \`<button class="bk-chip \${v3RF === k ? 'active' : ''}" onclick="v3RF('\${k}')">\${t}</button>\`;
  box.innerHTML = \`<div class="v3-tiles"><div class="v3-tile"><small>Network users</small><b>\${all.length}</b></div><div class="v3-tile"><small>Resellers</small><b>\${res.length}</b></div><div class="v3-tile"><small>Network wallet</small><b>\${pxMoney(netBal)}</b></div><div class="v3-tile"><small>Commission rate</small><b>\${rsCfg.commissionPct || 1}%</b></div></div>
  <input class="v3-find" id="v3-find" placeholder="Search username..." value="\${escH(v3Find)}" oninput="v3Find(this.value)"><div class="v3-chips">\${chip('all', 'All')}\${chip('res', 'Resellers')}\${chip('usr', 'Users')}</div>
  \${list.length ? list.map(([id, u]) => { const bal = parseFloat(u.balance) || 0, isR = u.role === 'Reseller', keys = u.keyCount || Object.keys(u.generatedKeys || {}).length || 0;
    const mk = isR ? '' : (rsCfg.enabled && bal >= rsCfg.minBalance ? \`<button class="v3-btn sm" onclick="makeReseller('\${escH(id)}')"><i class="fas fa-crown"></i> Make Reseller</button>\` : \`<button class="v3-btn sm ghost" disabled>Needs ₹\${rsCfg.minBalance}</button>\`);
    return \`<div class="v3-ur"><div class="v3-ur-h"><div class="v3-av">\${escH(String(u.username || '?').charAt(0).toUpperCase())}</div><div><b>@\${escH(u.username)}</b><small>\${u.joinedAt ? 'Joined ' + new Date(u.joinedAt).toLocaleDateString() : 'Joined via your link'}</small></div><span class="v3-badge \${isR ? 'res' : ''}">\${isR ? 'RESELLER' : 'USER'}</span></div>
    <div class="v3-ur-m"><div><b>\${pxMoney(bal)}</b><small>Balance</small></div><div><b>\${keys}</b><small>Keys</small></div><div><b>\${u.status === 'Banned' ? 'Banned' : 'Active'}</b><small>Status</small></div></div>
    <div class="v3-row">\${mk}<button class="v3-btn sm jade" onclick="v3TransferAsk('\${escH(id)}')"><i class="fas fa-plus"></i> Add Balance</button><button class="v3-btn sm ghost" onclick="v3CopyU('\${escH(u.username)}')"><i class="fas fa-copy"></i> Copy</button></div></div>\`; }).join('')
    : '<div class="v3-card" style="text-align:center;color:var(--v3-mut);font-size:13px">Is filter me koi user nahi. Refer And Earn se link share karo.</div>'}\`;
}

/* ---------- Auth page extras ---------- */
function v3Auth() {
  document.querySelectorAll('#auth-screen .lm-card').forEach(card => {
    if (card.dataset.v3) return; card.dataset.v3 = 1;
    const sub = card.querySelector('.cy-sub'); const hero = document.createElement('div'); hero.className = 'v3-auth-hero';
    hero.innerHTML = '<b>Instant keys. Auto UPI top-up. Reseller API.</b><span>India ka sabse tez premium panel store</span>'; sub.parentNode.insertBefore(hero, sub.nextSibling);
    const tr = document.createElement('div'); tr.className = 'v3-trust'; tr.innerHTML = '<div><i class="fas fa-bolt"></i> Instant delivery</div><div><i class="fas fa-qrcode"></i> Auto UPI deposit</div><div><i class="fas fa-shield-halved"></i> Secure wallet</div><div><i class="fas fa-headset"></i> Live support</div>';
    const anchor = card.querySelector('.lm-toggle:last-of-type') || card.querySelector('.lm-foot'); anchor.parentNode.insertBefore(tr, card.querySelector('.lm-foot'));
    const so = document.createElement('div'); so.className = 'v3-socials'; so.setAttribute('data-v3-soc', ''); card.insertBefore(so, card.querySelector('.lm-foot'));
    card.querySelectorAll('.lm-field input[type=password]').forEach(i => { const b = document.createElement('button'); b.type = 'button'; b.className = 'v3-eye'; b.innerHTML = '<i class="fas fa-eye"></i>'; b.onclick = () => { const s = i.type === 'password'; i.type = s ? 'text' : 'password'; b.innerHTML = '<i class="fas fa-eye' + (s ? '-slash' : '') + '"></i>'; }; i.parentNode.appendChild(b); });
  });
  const sp = document.getElementById('signup-pass');
  if (sp && !document.getElementById('v3-meter')) { const f = sp.closest('.lm-field'); const m = document.createElement('div'); m.id = 'v3-meter'; m.innerHTML = '<div class="v3-meter"><i></i></div><div class="v3-meter-t"></div>'; f.parentNode.insertBefore(m, f.nextSibling);
    sp.addEventListener('input', () => { const p = sp.value; let s = 0; if (p.length >= 6) s++; if (p.length >= 10) s++; if (/[A-Z]/.test(p) && /[a-z]/.test(p)) s++; if (/\\d/.test(p) && /[^A-Za-z0-9]/.test(p)) s++; const c = ['#ff4d4d', '#ff9a2e', '#ffd23e', '#18d8a2', '#18d8a2'][s], t = ['Too short', 'Weak', 'Okay', 'Strong', 'Excellent'][p ? s : 0]; m.querySelector('i').style.cssText = \`width:\${p ? (s + 1) * 20 : 0}%;background:\${c}\`; m.querySelector('.v3-meter-t').textContent = p ? t : ''; }); }
}
function v3PaintSocials() {
  const L = v3Links(); const html = [['telegramUrl', 'fab fa-telegram-plane'], ['whatsappUrl', 'fab fa-whatsapp'], ['youtubeUrl', 'fab fa-youtube'], ['instagramUrl', 'fab fa-instagram']].filter(x => /^https:\\/\\//i.test(L[x[0]] || '')).map(x => \`<a href="\${escH(L[x[0]])}" target="_blank" rel="noopener" aria-label="\${x[0]}"><i class="\${x[1]}"></i></a>\`).join('');
  document.querySelectorAll('[data-v3-soc]').forEach(e => e.innerHTML = html);
}

/* ---------- dock + whatsapp float ---------- */
function v3Dock() {
  if (document.getElementById('v3-dock')) return; const app = document.getElementById('main-app'); if (!app) return;
  const d = document.createElement('div'); d.id = 'v3-dock'; d.innerHTML = [['Dashboard', 'fa-house', 'Home'], ['BuyKeys', 'fa-cart-shopping', 'Buy'], ['AddFunds', 'fa-plus', 'Deposit', 'mid'], ['MyKeys', 'fa-key', 'Keys'], ['Support', 'fa-headset', 'Help']].map(x => \`<button data-t="\${x[0]}" class="\${x[3] || ''}" onclick="switchTab('\${x[0]}')"><i class="fas \${x[1]}"></i><span>\${x[2]}</span></button>\`).join('');
  app.appendChild(d); const w = document.createElement('button'); w.id = 'v3-wa'; w.setAttribute('aria-label', 'WhatsApp'); w.innerHTML = '<i class="fab fa-whatsapp"></i>'; w.onclick = () => v3Ch('whatsappUrl'); app.appendChild(w);
  const old = window.switchTab; window.switchTab = (t) => { old(t); v3Sync(t); window.scrollTo({ top: 0 }); if (t === 'AddFunds') v3RenderDeposit(); if (t === 'Support') v3BuildSupport(); if (t === 'MyResellers') v3RenderNet(); };
}
function v3Sync(t) { document.querySelectorAll('#v3-dock button').forEach(b => b.classList.toggle('on', b.dataset.t === t)); }
const v3Obs = new MutationObserver(() => { const on = getComputedStyle(document.getElementById('main-app')).display !== 'none'; const d = document.getElementById('v3-dock'); if (d) d.classList.toggle('on', on); });
function v3Render() { try { v3Security(); v3RenderSec(); v3RenderDash(); v3RenderDeposit(); v3RenderNet(); v3BuildSupport(); } catch (e) { console.warn('v3', e); } }
window.v3Render = v3Render;


/* ---------- user account security: login history + idle auto-logout ---------- */
let v3SecFor = '', v3Last = Date.now();
function v3Dev() { const u = navigator.userAgent; const os = /Android ([\\d.]+)/.test(u) ? 'Android ' + RegExp.$1 : /iPhone|iPad/.test(u) ? 'iOS' : /Windows/.test(u) ? 'Windows' : /Mac OS X/.test(u) ? 'macOS' : /Linux/.test(u) ? 'Linux' : 'Device'; const br = /Edg\\//.test(u) ? 'Edge' : /SamsungBrowser/.test(u) ? 'Samsung' : /Chrome\\//.test(u) ? 'Chrome' : /Firefox\\//.test(u) ? 'Firefox' : /Safari\\//.test(u) ? 'Safari' : 'Browser'; return br + ' on ' + os; }
function v3Security() {
  if (!currentUserId || v3SecFor === currentUserId) return; v3SecFor = currentUserId;
  const k = 'v3_login_' + currentUserId;
  try { if (!sessionStorage.getItem(k)) { sessionStorage.setItem(k, '1'); push(ref(db, \`users/\${currentUserId}/login_log\`), { ts: Date.now(), device: v3Dev() }).then(async () => { const g = (await get(ref(db, \`users/\${currentUserId}/login_log\`))).val() || {}; const ks = Object.keys(g).sort((a, b) => (g[a].ts || 0) - (g[b].ts || 0)); for (const x of ks.slice(0, Math.max(0, ks.length - 10))) await remove(ref(db, \`users/\${currentUserId}/login_log/\${x}\`)); }).catch(() => {}); } } catch (e) {}
}
window.v3Idle = (m) => { try { localStorage.setItem('v3_idle', m); } catch (e) {} v3RenderSec(); showToast(m ? 'Auto-logout ' + m + ' min par set' : 'Auto-logout band'); };
function v3RenderSec() {
  const v = document.getElementById('view-Profile'); if (!v) return; let c = document.getElementById('v3-sec');
  if (!c) { c = document.createElement('div'); c.id = 'v3-sec'; c.className = 'v3-card v3-wrap'; const h = v.querySelector('.panel-heading'); h.parentNode.insertBefore(c, h.nextSibling); }
  const log = Object.values(userData.login_log || {}).filter(Boolean).sort((a, b) => b.ts - a.ts).slice(0, 6), idle = Number(localStorage.getItem('v3_idle') || 30);
  c.innerHTML = \`<h4><i class="fas fa-shield-halved" style="color:var(--v3-jade)"></i> Account security</h4>
    <span style="font-size:12px;color:var(--v3-mut)">Auto-logout (inactive rehne par)</span><div class="v3-chips" style="margin:8px 0 12px">\${[[15, '15 min'], [30, '30 min'], [60, '1 hour'], [0, 'Never']].map(x => \`<button class="\${idle === x[0] ? 'on' : ''}" onclick="v3Idle(\${x[0]})">\${x[1]}</button>\`).join('')}</div>
    <span style="font-size:12px;color:var(--v3-mut)">Recent logins — koi anjaan device dikhe to turant password badlo</span>
    <div class="v3-feed" style="margin:8px 0 12px">\${log.length ? log.map((l, i) => \`<div><span>\${escH(l.device)}<small>\${new Date(l.ts).toLocaleString('en-IN')}</small></span><span class="\${i ? '' : 'v3-pos'}">\${i ? '' : 'Latest'}</span></div>\`).join('') : '<div style="color:var(--v3-mut)">Pehla login record ho raha hai…</div>'}</div>
    <div class="v3-row"><button class="v3-btn sm" onclick="document.querySelector('#view-Profile .pz-tabs button:nth-child(2)')&&document.querySelector('#view-Profile .pz-tabs button:nth-child(2)').click()"><i class="fas fa-key"></i> Change password</button><button class="v3-btn sm ghost" onclick="document.getElementById('btn-logout').click()"><i class="fas fa-right-from-bracket"></i> Logout this device</button></div>\`;
}
['click', 'keydown', 'touchstart', 'scroll'].forEach(e => window.addEventListener(e, () => { v3Last = Date.now(); }, { passive: true }));
setInterval(() => { if (!currentUserId) return; const m = Number(localStorage.getItem('v3_idle') || 30); if (m > 0 && Date.now() - v3Last > m * 60000) { showToast('Inactive rehne se logout kar diya gaya', 'error'); document.getElementById('btn-logout').click(); } }, 30000);

/* ---------- Buy Keys: sort bar ---------- */
window.v3SetSort = (s) => { v3Sort = s; document.querySelectorAll('.v3-sort button').forEach(b => b.classList.toggle('active', b.dataset.s === s)); renderBuyKeysGrid(); };
function v3SortList(list) { const lo = p => Math.min(...p.plans.map(x => x.price)); if (v3Sort === 'low') return list.sort((a, b) => lo(a) - lo(b)); if (v3Sort === 'high') return list.sort((a, b) => lo(b) - lo(a)); if (v3Sort === 'az') return list.sort((a, b) => a.name.localeCompare(b.name)); return list; }
function v3BuildBuy() { const v = document.getElementById('view-BuyKeys'); if (!v || document.getElementById('v3-sortbar')) return; const sec = [...v.querySelectorAll('.bk-sec')].find(e => /MARKETPLACE/.test(e.textContent)); if (!sec) return; const d = document.createElement('div'); d.id = 'v3-sortbar'; d.className = 'v3-sort'; d.innerHTML = [['default', 'Default'], ['low', 'Price ↑'], ['high', 'Price ↓'], ['az', 'A–Z']].map(x => \`<button class="bk-chip \${x[0] === 'default' ? 'active' : ''}" data-s="\${x[0]}" onclick="v3SetSort('\${x[0]}')">\${x[1]}</button>\`).join(''); sec.parentNode.insertBefore(d, sec.nextSibling); const bal = v.querySelector('.bk-balbar'); if (bal && !bal.querySelector('.v3-btn')) { const b = document.createElement('button'); b.className = 'v3-btn sm'; b.innerHTML = '<i class="fas fa-plus"></i> ADD'; b.onclick = () => switchTab('AddFunds'); bal.appendChild(b); bal.style.cssText += ';display:flex;align-items:center;justify-content:space-between;gap:8px'; } }

v3Auth(); v3Dock(); v3BuildBuy(); v3PaintSocials();
v3Obs.observe(document.getElementById('main-app'), { attributes: true, attributeFilter: ['style'] });
get(ref(db, 'site_settings/links')).then(s => { if (s.exists() && !Object.keys(siteLinks).length) { siteLinks = s.val() || {}; v3PaintSocials(); } }).catch(() => {});

        __bootReady = true;

        // watchdog: loader kabhi atka na rahe
        setTimeout(() => { try { if (!loader.classList.contains('hidden')) { loader.classList.add('hidden'); showToast('Connection slow hai. Page reload karke dobara try karo.', 'error'); } } catch (e) {} }, 10000);
    </script>
</body>
</html>
`;

/* ===================== server.js ===================== */
// 𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩 - Render Web Service: serves the site (public/) + secure payment API (/api/*).
// No npm dependencies (Node 18+). Secrets live ONLY in environment variables / Firebase server-only nodes.
const http = require('http');
const path = require('path');
const { FirebaseDB } = __load('firebase');
const { Payments, PayError } = __load('payments');
const { safeRequest } = __load('netguard');
const { Notifier } = __load('notify');

const VERSION = '2.1.0';
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.webp': 'image/webp', '.txt': 'text/plain; charset=utf-8' };

function createApp(env = process.env) {
  const fb = new FirebaseDB(env);
  const pay = new Payments(fb, env, console);
  const notify = new Notifier(fb, env, console); pay.notify = notify;
  const origins = new Set(String(env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim().replace(/\/$/, '')).filter(Boolean));
  const publicBase = String(env.PUBLIC_BASE_URL || env.RENDER_EXTERNAL_URL || '').replace(/\/$/, '');
  const staticSupplierHosts = new Set(['bantibhaiya.to', ...String(env.GW_ALLOWED_HOSTS || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean)]);

  /* ---------- tiny in-memory rate limiter ---------- */
  const buckets = new Map();
  const limited = (ip, name, max, windowMs = 60000) => {
    const k = name + '|' + ip; const now = Date.now(); let b = buckets.get(k);
    if (!b || now > b.reset) b = { n: 0, reset: now + windowMs }; b.n++; buckets.set(k, b);
    if (buckets.size > 5000) for (const [kk, v] of buckets) if (now > v.reset) buckets.delete(kk);
    return b.n > max;
  };
  const clientIp = (req) => String((req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || '');

  /* ---------- helpers ---------- */
  const send = (res, status, obj, extra = {}) => { const body = JSON.stringify(obj); res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extra }); res.end(body); };
  const ok = (res, data) => send(res, 200, { ok: true, data });
  const fail = (res, status, code, message) => send(res, status, { ok: false, error: { code, message } });
  const readBody = (req, limit = 100 * 1024) => new Promise((resolve, reject) => {
    const chunks = []; let n = 0;
    req.on('data', (c) => { n += c.length; if (n > limit) { reject(new PayError('Request too large', 'ETOOBIG', 413)); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
  const parseBody = async (req) => {
    const raw = await readBody(req); if (!raw) return {};
    const ct = String(req.headers['content-type'] || '');
    if (ct.includes('application/json')) { try { return JSON.parse(raw); } catch (e) { throw new PayError('JSON galat hai', 'EBADJSON', 400); } }
    if (ct.includes('application/x-www-form-urlencoded')) return Object.fromEntries(new URLSearchParams(raw));
    try { return JSON.parse(raw); } catch (e) { return Object.fromEntries(new URLSearchParams(raw)); }
  };
  const cors = (req, res) => {
    const o = String(req.headers.origin || '').replace(/\/$/, '');
    if (o && origins.has(o)) { res.setHeader('Access-Control-Allow-Origin', o); res.setHeader('Vary', 'Origin'); res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key'); res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS'); res.setHeader('Access-Control-Max-Age', '600'); }
  };
  const needFb = (res) => { if (fb.configured()) return false; fail(res, 503, 'ENOFB', 'Server me Firebase credentials set nahi hain (FIREBASE_SERVICE_ACCOUNT env variable). Deployment guide dekho.'); return true; };
  const baseOf = (req) => publicBase || ((req.headers['x-forwarded-proto'] || 'http') + '://' + req.headers.host);

  /* ---------- supplier proxy (/api/gw) : same behaviour as the old Vercel function, but SSRF-hardened ---------- */
  let hostCache = { t: 0, hosts: new Set() };
  async function supplierHosts() {
    if (Date.now() - hostCache.t < 60000) return hostCache.hosts;
    const hosts = new Set(staticSupplierHosts);
    try { const s = (await fb.get('suppliers')) || {}; Object.values(s).forEach(o => ['apiUrl', 'balanceUrl'].forEach(f => { try { if (o && o[f]) hosts.add(new URL(o[f]).hostname.toLowerCase()); } catch (e) {} })); } catch (e) {}
    hostCache = { t: Date.now(), hosts }; return hosts;
  }
  async function handleGw(req, res, url) {
    const blocked = (code, msg) => { res.writeHead(code, { 'Content-Type': 'application/json', 'x-gw': 'blocked', 'Cache-Control': 'no-store' }); res.end(JSON.stringify({ status: 'error', message: msg })); };
    let u; try { u = new URL(url.searchParams.get('u') || ''); } catch (e) { return blocked(400, 'bad url'); }
    const host = u.hostname.toLowerCase(); const allowed = await supplierHosts();
    if (!allowed.has(host)) return blocked(403, 'host not allowed');
    const headers = { Accept: 'application/json' }; const key = u.searchParams.get('api_key'); if (key) headers['X-Api-Key'] = key;
    if (req.headers['x-master-key']) headers['x-master-key'] = String(req.headers['x-master-key']).slice(0, 300);
    let body; const method = req.method === 'POST' ? 'POST' : 'GET';
    if (method === 'POST') { headers['Content-Type'] = 'application/x-www-form-urlencoded'; body = await readBody(req); }
    u.protocol = 'https:';
    try {
      const r = await safeRequest({ url: u.toString(), method, headers, body, timeoutMs: 20000, allowedHosts: allowed });
      let okJson = true; try { JSON.parse(r.text); } catch (e) { okJson = false; }
      res.writeHead(200, { 'Content-Type': 'application/json', 'x-gw': 'ok', 'Cache-Control': 'no-store' });
      res.end(okJson ? r.text : JSON.stringify({ status: 'error', message: 'Gateway ne JSON nahi diya (HTTP ' + r.status + ')' }));
    } catch (e) {
      if (e.code === 'EGWBLOCKED') return blocked(403, e.message);
      res.writeHead(200, { 'Content-Type': 'application/json', 'x-gw': 'ok', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ status: 'error', message: 'Gateway timeout / unreachable' }));
    }
  }

  /* ---------- reseller API v1 (/api/v1/*) ---------- */
  async function apiV1Auth(req, res, permission) {
    if (needFb(res)) return null;
    const raw = String(req.headers['x-api-key'] || '').trim() || ((/^Bearer\s+(.+)$/i.exec(String(req.headers.authorization || '')) || [])[1] || '').trim();
    if (!raw) { fail(res, 401, 'EAUTH', 'API key missing'); return null; }
    const clients = (await fb.get('api_clients')) || {};
    const users = (await fb.get('users')) || {};
    let uid = null, user = null, client = null;
    for (const [id, c] of Object.entries(clients)) {
      if (c && c.status === 'active' && String(users[id]?.apiKey || '') === raw) { uid = id; user = users[id] || {}; client = c; break; }
    }
    if (!uid) {
      // Custom username/password panel users are not Firebase Auth users, so the browser
      // cannot safely create api_clients through client-side Firebase rules.
      // If a user's current API key matches, provision the server-side API client record
      // automatically on first authenticated API request.
      for (const [id, u] of Object.entries(users)) {
        if (u && String(u.apiKey || '') === raw && String(u.role || '').toLowerCase() === 'reseller') {
          uid = id; user = u;
          client = { uid: id, username: u.username || '', status: 'active', createdAt: Date.now(),
            permissions: { 'products.read': true, 'balance.read': true, 'orders.create': true, 'orders.read': true },
            rateLimit: 60, requests: 0 };
          try { await fb.set(`api_clients/${id}`, client); } catch (e) {}
          break;
        }
      }
    }
    if (!uid || !client || client.status !== 'active') { fail(res, 401, 'EAUTH', 'API key invalid ya revoked hai'); return null; }
    const perms = client.permissions || {};
    if (permission && perms[permission] === false) { fail(res, 403, 'EFORBIDDEN', 'API permission allowed nahi hai'); return null; }
    const limit = Math.max(1, Number(client.rateLimit) || 60);
    if (limited(clientIp(req), 'api-v1-' + uid, limit)) { fail(res, 429, 'ERATE', 'API rate limit exceed ho gaya'); return null; }
    try { await fb.update(`api_clients/${uid}`, { requests: (Number(client.requests) || 0) + 1, lastRequestAt: Date.now() }); } catch (e) {}
    return { uid, user, client };
  }
  const apiV1Reply = (res, status, success, data) => send(res, status, { success, ...(success ? { data } : { error: data }) });
  const apiV1Products = async () => {
    const [sp, mg] = await Promise.all([fb.get('store_products'), fb.get('management')]);
    const products = [];
    const src = sp || {};
    const prices = mg || {};
    for (const [key, raw] of Object.entries(src)) {
      const m = raw || {};
      const plansObj = prices[key] || m.plans || {};
      const plans = Object.entries(plansObj).map(([pk, x]) => ({
        duration: String(x?.daysPlan || pk),
        price: Number(x?.priceRate) || 0,
        resellerPrice: x?.resellerPrice != null && x?.resellerPrice !== '' ? Number(x.resellerPrice) : null
      })).filter(x => x.price > 0 || x.resellerPrice != null);
      const pid = m.pid != null ? String(m.pid) : '';
      if (!pid) continue;
      products.push({ pid, product_id: pid, name: String(m.name || m.productName || key), status: String(m.status || 'ACTIVE').toUpperCase(), category: String(m.category || m.game || ''), plans });
    }
    return products;
  };
  async function apiV1Order(req, res, auth, body) {
    const pid = String(body.pid ?? body.product_id ?? '').trim();
    const duration = String(body.duration ?? '').trim();
    const qty = Math.max(1, Math.min(100, parseInt(body.quantity ?? body.qty ?? 1, 10) || 1));
    if (!pid || !duration) return apiV1Reply(res, 400, false, { code: 'EBADREQUEST', message: 'pid/product_id aur duration required hain' });
    const products = await apiV1Products();
    const product = products.find(p => String(p.pid) === pid && p.status !== 'INACTIVE');
    if (!product) return apiV1Reply(res, 404, false, { code: 'ENOTFOUND', message: 'Product PID nahi mila' });
    const plan = product.plans.find(x => String(x.duration).toLowerCase() === duration.toLowerCase());
    if (!plan) return apiV1Reply(res, 404, false, { code: 'EDURATION', message: 'Is product ka duration nahi mila' });
    const reseller = String(auth.user.role || '').toLowerCase() === 'reseller';
    const unitPrice = reseller && plan.resellerPrice != null ? plan.resellerPrice : plan.price;
    const total = Math.round(unitPrice * qty * 100) / 100;
    const maps = (await fb.get('pid_mappings')) || {};
    // Fallback: use ARYAN PID + duration against mapping records if productKey lookup above is unavailable.
    const productKeys = Object.entries((await fb.get('store_products')) || {}).filter(([k,v]) => String(v?.pid || '') === pid).map(([k])=>k);
    const cands = Object.values(maps).filter(m => m && m.enabled !== false && productKeys.includes(String(m.productKey)) && String(m.planKey || '') === String(duration)).sort((a,b)=>(Number(a.priority)||100)-(Number(b.priority)||100));
    if (!cands.length) return apiV1Reply(res, 409, false, { code: 'EMAPPING', message: 'Is PID/duration ka supplier mapping nahi hai' });
    const current = Number((await fb.get(`users/${auth.uid}/balance`)) || 0);
    if (current < total) return apiV1Reply(res, 402, false, { code: 'EBALANCE', message: `Insufficient balance. Required ₹${total.toFixed(2)}, available ₹${current.toFixed(2)}` });
    const deb = await fb.transaction(`users/${auth.uid}/balance`, cur => { const n=Number(cur)||0; return n >= total ? Math.round((n-total)*100)/100 : undefined; });
    if (!deb.committed) return apiV1Reply(res, 409, false, { code: 'EBALANCE', message: 'Balance change nahi ho saka, retry karo' });
    let keys = [], used = null, lastErr = 'Supplier ne key nahi di';
    const allowed = await supplierHosts();
    try {
      for (const m of cands) {
        const s = (await fb.get(`suppliers/${m.supplierId}`)) || {};
        if (!s.enabled || !s.apiUrl || !s.apiKey) continue;
        try {
          const u = new URL(s.apiUrl); const host=u.hostname.toLowerCase(); if (!allowed.has(host)) throw Object.assign(new Error('Supplier host allowed nahi hai'), {code:'EGWBLOCKED'});
          const headers={'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json'}; if (s.masterKey) headers['x-master-key']=String(s.masterKey).slice(0,300);
          const r=await safeRequest({url:s.apiUrl,method:'POST',headers,body:new URLSearchParams({api_key:String(s.apiKey),action:'buy',product_id:String(m.supplierPid),duration:String(m.supplierDuration || duration),quantity:String(qty)}).toString(),timeoutMs:20000,allowedHosts:allowed});
          const j=(()=>{try{return JSON.parse(r.text)}catch(e){return null}})();
          const got=j && Array.isArray(j.keys)?j.keys.filter(Boolean):(j&&j.key?[j.key]:[]);
          if (got.length >= qty) { keys=got.slice(0,qty); used=m; break; }
          lastErr=(j&&(j.message||j.error))||`Supplier HTTP ${r.status}`;
        } catch(e) { lastErr=e.message||'Supplier request failed'; }
      }
      if (!keys.length) throw Object.assign(new Error(lastErr), {code:'ESUPPLIER'});
      const orderId='api_'+Date.now().toString(36)+'_'+Math.random().toString(36).slice(2,8);
      for (const k of keys) await fb.push(`users/${auth.uid}/generatedKeys`, { product: product.name, pid, duration: plan.duration, qty: 1, keyCode:String(k), timestamp:new Date().toISOString(), source:'api', supplier:true, price:unitPrice });
      await fb.push('orders', { uid:auth.uid, username:auth.user.username||'', productKey:used.productKey, product:product.name, pid, duration:plan.duration, planKey:plan.duration, qty:keys.length, unitPrice, total:Math.round(unitPrice*keys.length*100)/100, status:'delivered', source:'api', apiOrderId:orderId, supplierId:used.supplierId, supplierPid:used.supplierPid, ts:Date.now() });
      await fb.push(`users/${auth.uid}/transactions`, { type:'API Purchase', amount:-Math.round(unitPrice*keys.length*100)/100, description:`API order ${orderId} - ${product.name}`, date:new Date().toLocaleString(), ts:Date.now() });
      return apiV1Reply(res, 200, true, { order_id:orderId, pid, product:product.name, duration:plan.duration, quantity:keys.length, unit_price:unitPrice, total:Math.round(unitPrice*keys.length*100)/100, status:'delivered', keys });
    } catch(e) {
      await fb.transaction(`users/${auth.uid}/balance`, cur=>Math.round(((Number(cur)||0)+total)*100)/100).catch(()=>{});
      return apiV1Reply(res, 502, false, { code:e.code||'ESUPPLIER', message:e.message||'Supplier purchase failed; balance refunded' });
    }
  }

  /* ---------- routes ---------- */
  async function api(req, res, url) {
    const ip = clientIp(req); const p = url.pathname; const m = req.method;
    if (p === '/api/health' && m === 'GET') {
      const out = { status: 'up', version: VERSION, time: new Date().toISOString(), firebaseConfigured: fb.configured() };
      if (url.searchParams.get('deep') === '1' && fb.configured()) { try { await fb.get('site_settings/maintenance'); out.firebase = 'reachable'; } catch (e) { out.firebase = 'error: ' + e.message; } }
      return ok(res, out);
    }
    if (p === '/api/v1/products' && m === 'GET') {
      const a = await apiV1Auth(req, res, 'products.read'); if (!a) return;
      try { return apiV1Reply(res, 200, true, await apiV1Products()); } catch(e) { return apiV1Reply(res, 500, false, { code:'EAPI', message:e.message }); }
    }
    if (p === '/api/v1/balance' && m === 'GET') {
      const a = await apiV1Auth(req, res, 'balance.read'); if (!a) return;
      try { const balance=Number((await fb.get(`users/${a.uid}/balance`))||0); return apiV1Reply(res,200,true,{balance, currency:'INR'}); } catch(e) { return apiV1Reply(res,500,false,{code:'EAPI',message:e.message}); }
    }
    if (p === '/api/v1/order' && m === 'POST') {
      const a = await apiV1Auth(req, res, 'orders.create'); if (!a) return;
      try { return await apiV1Order(req,res,a,await parseBody(req)); } catch(e) { return apiV1Reply(res,500,false,{code:'EAPI',message:e.message}); }
    }
    if (p.startsWith('/api/v1/order/') && m === 'GET') {
      const a = await apiV1Auth(req, res, 'orders.read'); if (!a) return;
      const oid=decodeURIComponent(p.slice('/api/v1/order/'.length));
      const all=(await fb.get('orders'))||{}; const found=Object.values(all).find(o=>o && o.uid===a.uid && String(o.apiOrderId||o.order_id||'')===oid);
      if (!found) return apiV1Reply(res,404,false,{code:'ENOTFOUND',message:'Order nahi mila'});
      return apiV1Reply(res,200,true,found);
    }
    if (p === '/api/v1/orders' && m === 'GET') {
      const a = await apiV1Auth(req, res, 'orders.read'); if (!a) return;
      const all=(await fb.get('orders'))||{}; const list=Object.values(all).filter(o=>o&&o.uid===a.uid&&o.source==='api').sort((x,y)=>(Number(y.ts)||0)-(Number(x.ts)||0));
      return apiV1Reply(res,200,true,list);
    }
    if (p === '/api/gw' && (m === 'GET' || m === 'POST')) { if (limited(ip, 'gw', 120)) return fail(res, 429, 'ERATE', 'Too many requests'); return handleGw(req, res, url); }

    if (p === '/api/pay/create' && m === 'POST') {
      if (limited(ip, 'create', Number(env.RATE_CREATE_PER_MIN) || 10)) return fail(res, 429, 'ERATE', 'Bahut zyada requests, 1 minute baad try karo');
      if (needFb(res)) return; const b = await parseBody(req);
      try { return ok(res, await pay.createPayment({ uid: b.uid, amount: b.amount, gatewayId: b.gatewayId, name: b.name, phone: b.phone, returnUrl: b.returnUrl, publicBase: baseOf(req) })); }
      catch (e) { return fail(res, e.status || 502, e.code || 'EGATEWAY', e.message); }
    }
    if (p === '/api/pay/verify' && m === 'POST') {
      if (limited(ip, 'verify', 90)) return fail(res, 429, 'ERATE', 'Too many requests');
      if (needFb(res)) return; const b = await parseBody(req);
      try { return ok(res, await pay.verifyPayment(b.orderId, { uid: b.uid })); } catch (e) { return fail(res, e.status || 500, e.code || 'EVERIFY', e.message); }
    }
    if (p === '/api/pay/cancel' && m === 'POST') {
      if (limited(ip, 'cancel', 30)) return fail(res, 429, 'ERATE', 'Too many requests');
      if (needFb(res)) return; const b = await parseBody(req);
      try { return ok(res, await pay.cancelPayment(b.orderId, b.uid)); } catch (e) { return fail(res, e.status || 500, e.code || 'ECANCEL', e.message); }
    }
    // Gateway webhook: the payload is NEVER trusted. We only take the order id and re-verify against the gateway API.
    if (p.startsWith('/api/pay/webhook/') && (m === 'POST' || m === 'GET')) {
      if (limited(ip, 'hook', 60)) return fail(res, 429, 'ERATE', 'Too many requests');
      if (needFb(res)) return; const b = m === 'POST' ? await parseBody(req) : {}; const q = url.searchParams;
      const oid = String(b.order_id || b.orderId || q.get('order_id') || q.get('orderId') || '').slice(0, 120);
      if (!oid) return fail(res, 400, 'EORDER', 'order_id missing');
      try { const r = await pay.verifyPayment(oid); return ok(res, { orderId: r.orderId, status: r.status }); } catch (e) { return fail(res, e.status || 500, e.code || 'EVERIFY', e.message); }
    }

    // Browser pings for signup / reseller. The server re-reads the database, so a fake ping can never produce a fake alert.
    if (p === '/api/notify' && m === 'POST') {
      if (limited(ip, 'notify', 30)) return fail(res, 429, 'ERATE', 'Too many requests');
      if (needFb(res)) return; const b = await parseBody(req);
      if (!['signup', 'reseller'].includes(b.event)) return fail(res, 400, 'EACTION', 'Unknown event');
      return ok(res, await notify.clientEvent(b.event, b.uid, String(b.via || '')));
    }
    return fail(res, 404, 'ENOTFOUND', 'API route nahi mila');
  }

  function serveStatic(req, res, url) {
    const rel = decodeURIComponent(url.pathname);
    if (rel !== '/' && rel !== '' && rel !== '/index.html') { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': MIME['.html'], 'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'strict-origin-when-cross-origin' });
    res.end(req.method === 'HEAD' ? undefined : INDEX_HTML);
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://x');
      if (env.NODE_ENV === 'production' && env.FORCE_HTTPS !== '0' && req.headers['x-forwarded-proto'] === 'http') { res.writeHead(301, { Location: 'https://' + req.headers.host + req.url }); return res.end(); }
      if (url.pathname.startsWith('/api/')) {
        cors(req, res);
        if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
        return await api(req, res, url);
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
      return serveStatic(req, res, url);
    } catch (e) {
      if (!res.headersSent) { if (e instanceof PayError) return fail(res, e.status, e.code, e.message); console.error('[server]', e); return fail(res, 500, 'EINTERNAL', 'Server error'); }
      try { res.end(); } catch (x) {}
    }
  });
  server.requestTimeout = 60000; server.headersTimeout = 20000;
  if (env.AUTO_RECONCILE !== '0') { pay.startReconciler(); notify.startWatcher(); }
  return { server, fb, pay, notify };
}

if (require.main === module) {
  const { server, fb } = createApp();
  const port = Number(process.env.PORT) || 3000;
  server.listen(port, '0.0.0.0', () => {
    console.log(`𝐌𝐮𝐬𝐤𝐚𝐧 𝐏𝐚𝐧𝐞𝐥 𝐒𝐡𝐨𝐩 server v${VERSION} listening on :${port}`);
    if (!fb.configured()) console.warn('WARNING: FIREBASE_SERVICE_ACCOUNT not set - payment API will return 503 until you add it.');
  });
  process.on('SIGTERM', () => server.close(() => process.exit(0)));
}
module.exports = { createApp };

/* ===================== firebase-rules-addendum.json (merge into Firebase console; not used at runtime) =====================
{
  "_README": "Ye POORA rules file NAHI hai. Apne maujooda rules me sirf ye nodes ADD/MERGE karo (replace mat karna, warna app toot jayegi). Server (service account) rules ko bypass karta hai, isliye sirf server in nodes me likh sakta hai.",
  "rules": {
    "gateway_secrets": {
      ".read": false,
      ".write": false
    },
    "pending_payments": {
      ".read": false,
      ".write": false
    },
    "payment_gateways": {
      ".read": true,
      ".write": false
    },
    "auto_payments": {
      ".read": "auth != null",
      ".write": false
    },
    "gateway_logs": {
      ".read": "auth != null",
      ".write": false
    },
    "audit_logs": {
      ".read": "auth != null",
      ".write": false
    },
    "notify_secrets": {
      ".read": false,
      ".write": false
    },
    "notify_config": {
      ".read": false,
      ".write": false
    },
    "notify_state": {
      ".read": false,
      ".write": false
    },
    "notify_sent": {
      ".read": false,
      ".write": false
    },
    "notify_logs": {
      ".read": false,
      ".write": false
    }
  }
}
*/

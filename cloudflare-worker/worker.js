/**
 * Syncora Chunk Manager - core logic (v2)
 * Bindings:  DB (D1)
 * Secrets:   ADMIN_SECRET, TOKEN_SECRET (32+ chars)
 * Optional:  ALLOWED_ORIGINS, CLAIM_LEASE_SECONDS, LICENSE_CHECK ("off" to skip local activation_codes check)
 * The Worker never receives file bytes. It stores metadata, hashes, status and Telegram references only.
 */

const VERSION = "2.0.0";
const STATUSES = ["PENDING", "UPLOADING", "SUCCESS", "FAILED", "UNKNOWN"];
const MAX_BODY_BYTES = 1024 * 1024;
const MAX_MANIFEST_BATCH = 2000;
const MAX_FILE_CHUNKS = 100000;
const DAY = 86400000;
const SESSION_MS = 12 * 3600 * 1000;
const ACTIVE_WINDOW_MS = DAY;
const HASH_RE = /^[a-f0-9]{64}$/;
const ID_RE = /^[A-Za-z0-9._:\-]{1,128}$/;
const REQUIRED_TABLES = ["devices", "chunks", "files", "file_chunks", "admin_logs", "api_logs", "admin_sessions", "rate_limits", "activation_codes"];

class HttpError extends Error {
  constructor(status, code, message, extra) {
    super(message || code);
    this.status = status; this.code = code; this.extra = extra || {};
  }
}

/* ---------------------------------------------------------------- utils */
const enc = new TextEncoder();
const q = (R, sql, ...p) => R.env.DB.prepare(sql).bind(...p);
const clip = (s, n) => (s == null ? null : String(s).slice(0, n));

function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}
function b64urlToBytes(s) {
  return Uint8Array.from(atob(s.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0));
}
async function sha256Raw(value) {
  const hash = await crypto.subtle.digest("SHA-256", enc.encode(String(value)));
  return [...new Uint8Array(hash)].map(x => x.toString(16).padStart(2, "0")).join("");
}
async function secureEqual(a, b) {
  if (!a || !b) return false;
  const [x, y] = await Promise.all([sha256Raw(a), sha256Raw(b)]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}
function randomCode() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.getRandomValues(new Uint8Array(12));
  const s = [...bytes].map(b => alphabet[b % alphabet.length]).join("");
  return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 12)}`;
}
async function signToken(payload, secret) {
  const header = b64url(enc.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const data = b64url(enc.encode(JSON.stringify(payload)));
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(`${header}.${data}`));
  return `${header}.${data}.${b64url(sig)}`;
}
async function verifyToken(token, secret) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const head = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[0])));
    if (head.alg !== "HS256") return null;
    const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("HMAC", key, b64urlToBytes(parts[2]), enc.encode(`${parts[0]}.${parts[1]}`));
    if (!ok) return null;
    const payload = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[1])));
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
}
function parseCookies(h) {
  const out = {};
  for (const part of (h || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
function tokenConfigured(env) { return typeof env.TOKEN_SECRET === "string" && env.TOKEN_SECRET.length >= 32; }

/* ------------------------------------------------------------ responses */
function baseHeaders(R, extra) {
  const h = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    ...extra,
  };
  const origin = R.request.headers.get("Origin");
  const allowed = String(R.env.ALLOWED_ORIGINS || "").split(",").map(s => s.trim()).filter(Boolean);
  if (origin && allowed.includes(origin)) {
    h["Access-Control-Allow-Origin"] = origin;
    h["Vary"] = "Origin";
    h["Access-Control-Allow-Methods"] = "GET,POST,OPTIONS";
    h["Access-Control-Allow-Headers"] = "Content-Type,Authorization,X-Syncora-Admin";
    h["Access-Control-Allow-Credentials"] = "true";
  }
  return h;
}
function json(R, data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: baseHeaders(R, { "Content-Type": "application/json; charset=utf-8", ...extraHeaders }),
  });
}
function bg(R, promise) {
  const p = Promise.resolve(promise).catch(() => {});
  if (R.execCtx && R.execCtx.waitUntil) R.execCtx.waitUntil(p);
}

/* ------------------------------------------------------------ validation */
async function readJson(R, max = MAX_BODY_BYTES) {
  const cl = Number(R.request.headers.get("Content-Length") || 0);
  if (cl > max) throw new HttpError(413, "PAYLOAD_TOO_LARGE", "Request body too large");
  const text = await R.request.text();
  if (text.length > max) throw new HttpError(413, "PAYLOAD_TOO_LARGE", "Request body too large");
  try {
    const d = JSON.parse(text);
    if (!d || typeof d !== "object" || Array.isArray(d)) throw new Error("x");
    return d;
  } catch { throw new HttpError(400, "INVALID_JSON", "A valid JSON object body is required"); }
}
function needHash(v, name = "chunk_hash") {
  const h = String(v ?? "").trim().toLowerCase();
  if (!HASH_RE.test(h)) throw new HttpError(400, "INVALID_HASH", `${name} must be a 64-character lowercase hex SHA-256`);
  return h;
}
function needId(v, name = "file_id") {
  const s = String(v ?? "").trim();
  if (!ID_RE.test(s)) throw new HttpError(400, "INVALID_ID", `${name} must be 1-128 chars of A-Z a-z 0-9 . _ : -`);
  return s;
}
function needInt(v, name, min, max = Number.MAX_SAFE_INTEGER) {
  const n = typeof v === "number" ? v : (typeof v === "string" && /^\d+$/.test(v) ? Number(v) : NaN);
  if (!Number.isSafeInteger(n) || n < min || n > max) throw new HttpError(400, name === "size_bytes" ? "INVALID_SIZE" : "INVALID_NUMBER", `${name} must be an integer between ${min} and ${max}`);
  return n;
}
function optText(v, max) {
  if (v == null || v === "") return null;
  return String(v).replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, max) || null;
}
function pageParams(sp, defSize = 50) {
  const page = Math.max(1, parseInt(sp.get("page") || "1", 10) || 1);
  const size = Math.min(200, Math.max(1, parseInt(sp.get("page_size") || String(defSize), 10) || defSize));
  return { page, size, offset: (page - 1) * size };
}
function msParam(sp, name) {
  const v = sp.get(name);
  if (!v) return null;
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : null;
}
function likeArg(s) { return "%" + s.replace(/[\\%_]/g, m => "\\" + m) + "%"; }
function pubChunk(r) {
  if (!r) return null;
  return {
    chunk_hash: r.chunk_hash, file_id: r.file_id, chunk_index: r.chunk_index, total_chunks: r.total_chunks,
    size_bytes: r.size_bytes, status: r.status, telegram_ref: r.telegram_ref, telegram_message_id: r.telegram_message_id,
    attempts: r.attempts, last_error: r.last_error, uploaded_at: r.uploaded_at, updated_at: r.updated_at,
  };
}

/* ----------------------------------------------------------- rate limits */
async function rateLimit(R, key, limit, windowMs, binding) {
  // Preferred: Cloudflare native Rate Limiting binding (no D1 writes). Falls back to D1 counters.
  const rl = binding ? R.env[binding] : null;
  if (rl && typeof rl.limit === "function") {
    let r = null;
    try { r = await rl.limit({ key }); } catch { r = null; }
    if (r) {
      if (!r.success) throw new HttpError(429, "RATE_LIMITED", "Too many requests, slow down", { headers: { "Retry-After": "60" } });
      return;
    }
  }
  const now = Date.now();
  const w = Math.floor(now / windowMs);
  const row = await q(R, "INSERT INTO rate_limits(k,w,c,expires_at) VALUES(?,?,1,?) ON CONFLICT(k,w) DO UPDATE SET c=c+1 RETURNING c",
    key, w, (w + 1) * windowMs + 60000).first();
  if (Math.random() < 0.01) bg(R, q(R, "DELETE FROM rate_limits WHERE expires_at<?", now).run());
  if (row && row.c > limit) {
    const retry = Math.max(1, Math.ceil(((w + 1) * windowMs - now) / 1000));
    throw new HttpError(429, "RATE_LIMITED", "Too many requests, slow down", { headers: { "Retry-After": String(retry) } });
  }
}

/* ------------------------------------------- admin network guard (Access / IP) */
let jwksCache = { at: 0, team: "", keys: null };
async function getJwks(team, force) {
  if (!force && jwksCache.keys && jwksCache.team === team && Date.now() - jwksCache.at < 3600000) return jwksCache.keys;
  const r = await fetch(`https://${team}/cdn-cgi/access/certs`);
  if (!r.ok) throw new Error("jwks fetch failed");
  const j = await r.json();
  jwksCache = { at: Date.now(), team, keys: j.keys || [] };
  return jwksCache.keys;
}
async function verifyAccessJwt(jwt, team, aud) {
  try {
    const parts = jwt.split(".");
    if (parts.length !== 3) return null;
    const dec = x => JSON.parse(new TextDecoder().decode(b64urlToBytes(x)));
    const head = dec(parts[0]), payload = dec(parts[1]);
    if (head.alg !== "RS256") return null;
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    if (payload.iss !== "https://" + team) return null;
    if (!(Array.isArray(payload.aud) ? payload.aud : [payload.aud]).includes(aud)) return null;
    let jwk = (await getJwks(team, false)).find(k => k.kid === head.kid);
    if (!jwk) jwk = (await getJwks(team, true)).find(k => k.kid === head.kid);   // key rotation
    if (!jwk) return null;
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlToBytes(parts[2]), enc.encode(parts[0] + "." + parts[1]));
    return ok ? payload : null;
  } catch { return null; }
}
// Optional hardening. Without these variables the dashboard is protected by ADMIN_SECRET only.
//  ADMIN_ALLOWED_IPS = "1.2.3.4,5.6.7.8"   -> only these IPs may reach /admin*
//  ACCESS_TEAM_DOMAIN + ACCESS_AUD          -> require a valid Cloudflare Access JWT (also blocks the *.workers.dev bypass)
async function adminNetworkGuard(R) {
  const ips = String(R.env.ADMIN_ALLOWED_IPS || "").split(",").map(x => x.trim()).filter(Boolean);
  if (ips.length && !ips.includes(R.ip)) throw new HttpError(403, "ADMIN_IP_BLOCKED", "Admin is not available from this IP");
  if (R.env.ACCESS_TEAM_DOMAIN || R.env.ACCESS_AUD) {
    const team = String(R.env.ACCESS_TEAM_DOMAIN || ""), aud = String(R.env.ACCESS_AUD || "");
    if (!/^[a-z0-9-]+\.cloudflareaccess\.com$/i.test(team) || !aud)
      throw new HttpError(500, "SERVER_MISCONFIGURED", "ACCESS_TEAM_DOMAIN (xxx.cloudflareaccess.com) and ACCESS_AUD must both be set");
    const p = await verifyAccessJwt(R.request.headers.get("Cf-Access-Jwt-Assertion") || "", team, aud);
    if (!p) throw new HttpError(403, "ACCESS_REQUIRED", "Cloudflare Access login required");
  }
}

/* ------------------------------------------------------------------ auth */
async function requireDevice(R) {
  if (!tokenConfigured(R.env)) throw new HttpError(500, "SERVER_MISCONFIGURED", "Server secret is not configured");
  const auth = R.request.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) throw new HttpError(401, "UNAUTHORIZED", "Valid activation token required");
  const p = await verifyToken(auth.slice(7), R.env.TOKEN_SECRET);
  if (!p || typeof p.device_id !== "string" || !p.device_id || p.device_id.length > 200)
    throw new HttpError(401, "UNAUTHORIZED", "Valid activation token required");
  R.deviceId = p.device_id;
  await rateLimit(R, "dev:" + p.device_id, 900, 60000, "RL_DEVICE");
  const now = Date.now();
  if (R.env.LICENSE_CHECK !== "off") {
    const lic = await q(R, "SELECT is_revoked,expires_at,device_id FROM activation_codes WHERE code=?", String(p.code || "")).first();
    if (!lic || lic.is_revoked || (lic.expires_at && lic.expires_at <= now) || lic.device_id !== p.device_id)
      throw new HttpError(403, "LICENSE_INVALID", "License invalid, expired, or revoked");
  }
  const dev = await q(R, `INSERT INTO devices(device_id,first_seen_at,last_seen_at,created_at,updated_at) VALUES(?,?,?,?,?)
      ON CONFLICT(device_id) DO UPDATE SET last_seen_at=excluded.last_seen_at, updated_at=excluded.updated_at
      RETURNING is_blocked`, p.device_id, now, now, now, now).first();
  if (dev && dev.is_blocked) throw new HttpError(403, "DEVICE_BLOCKED", "This device is blocked");
  return p.device_id;
}

async function requireAdmin(R, { write = false } = {}) {
  if (!R.env.ADMIN_SECRET) throw new HttpError(503, "ADMIN_NOT_CONFIGURED", "ADMIN_SECRET is not configured");
  await rateLimit(R, "adm:" + R.ip, 240, 60000, "RL_ADMIN");
  const auth = R.request.headers.get("Authorization") || "";
  if (auth.startsWith("Bearer ")) {
    if (await secureEqual(auth.slice(7), R.env.ADMIN_SECRET)) return "bearer";
    throw new HttpError(401, "UNAUTHORIZED", "Unauthorized");
  }
  const sid = parseCookies(R.request.headers.get("Cookie")).syn_sess;
  if (sid && sid.length >= 32 && sid.length <= 128) {
    const row = await q(R, "SELECT 1 AS ok FROM admin_sessions WHERE token_hash=? AND expires_at>?", await sha256Raw(sid), Date.now()).first();
    if (row) {
      if (write && R.request.headers.get("X-Syncora-Admin") !== "1") throw new HttpError(403, "CSRF_BLOCKED", "Missing X-Syncora-Admin header");
      return "session";
    }
  }
  throw new HttpError(401, "UNAUTHORIZED", "Unauthorized");
}
function adminLog(R, action, detail, success = 1) {
  bg(R, q(R, "INSERT INTO admin_logs(created_at,action,actor,ip,detail,success) VALUES(?,?,?,?,?,?)",
    Date.now(), action, R.actor || "admin", R.ip, clip(detail, 500), success).run());
}

/* --------------------------------------------------------------- chunks */
async function expireStale(R, deviceId, hash) {
  await q(R, `UPDATE chunks SET status='UNKNOWN', last_error='Upload lease expired without confirmation', lease_expires_at=NULL, updated_at=?
    WHERE device_id=? AND chunk_hash=? AND status='UPLOADING' AND lease_expires_at IS NOT NULL AND lease_expires_at<?`,
    Date.now(), deviceId, hash, Date.now()).run();
}
async function expireAllStale(R) {
  const now = Date.now();
  await q(R, `UPDATE chunks SET status='UNKNOWN', lease_expires_at=NULL, last_error='Upload lease expired without confirmation', updated_at=?
    WHERE status='UPLOADING' AND lease_expires_at IS NOT NULL AND lease_expires_at<?`, now, now).run();
}
async function getChunk(R, deviceId, hash) {
  await expireStale(R, deviceId, hash);
  return await q(R, "SELECT * FROM chunks WHERE device_id=? AND chunk_hash=?", deviceId, hash).first();
}
function optSizeCheck(row, data) {
  const raw = data.size_bytes ?? data.size;
  if (raw === undefined || raw === null) return;
  const size = needInt(raw, "size_bytes", 0);
  if (row.size_bytes !== size)
    throw new HttpError(409, "SIZE_CONFLICT", "Same chunk_hash exists with a different size", { expected_size_bytes: row.size_bytes, received_size_bytes: size });
}

async function chunkCheck(R, deviceId, data) {
  const hash = needHash(data.chunk_hash);
  const row = await getChunk(R, deviceId, hash);
  if (!row) return json(R, { success: true, exists: false, already_uploaded: false, status: "MISSING", telegram_ref: null });
  optSizeCheck(row, data);
  const done = row.status === "SUCCESS";
  return json(R, { success: true, exists: done, already_uploaded: done, code: done ? "ALREADY_UPLOADED" : undefined, status: row.status, telegram_ref: row.telegram_ref, chunk: pubChunk(row) });
}

async function chunkClaim(R, deviceId, data) {
  const hash = needHash(data.chunk_hash);
  const fileId = needId(data.file_id);
  const size = needInt(data.size_bytes ?? data.size, "size_bytes", 0);
  const total = needInt(data.total_chunks, "total_chunks", 1, MAX_FILE_CHUNKS);
  const index = needInt(data.chunk_index, "chunk_index", 0, total - 1);
  const force = data.force_retry_unknown === true;
  const now = Date.now();
  await expireStale(R, deviceId, hash);
  await q(R, `INSERT OR IGNORE INTO chunks(device_id,file_id,chunk_hash,chunk_index,total_chunks,size_bytes,status,created_at,updated_at)
    VALUES(?,?,?,?,?,?,'PENDING',?,?)`, deviceId, fileId, hash, index, total, size, now, now).run();
  let row = await q(R, "SELECT * FROM chunks WHERE device_id=? AND chunk_hash=?", deviceId, hash).first();
  if (row.size_bytes !== size)
    throw new HttpError(409, "SIZE_CONFLICT", "Same chunk_hash exists with a different size", { expected_size_bytes: row.size_bytes, received_size_bytes: size });
  if (row.status === "SUCCESS")
    return json(R, { success: true, should_upload: false, code: "ALREADY_UPLOADED", status: "SUCCESS", telegram_ref: row.telegram_ref });
  const leaseMs = Math.min(3600, Math.max(30, Number(R.env.CLAIM_LEASE_SECONDS) || 900)) * 1000;
  const allowed = force ? "('PENDING','FAILED','UNKNOWN')" : "('PENDING','FAILED')";
  const res = await q(R, `UPDATE chunks SET status='UPLOADING', attempts=attempts+1, lease_expires_at=?, last_error=NULL,
      file_id=COALESCE(file_id,?), chunk_index=COALESCE(chunk_index,?), total_chunks=COALESCE(total_chunks,?), updated_at=?
      WHERE device_id=? AND chunk_hash=? AND status IN ${allowed}`,
    now + leaseMs, fileId, index, total, now, deviceId, hash).run();
  row = await q(R, "SELECT * FROM chunks WHERE device_id=? AND chunk_hash=?", deviceId, hash).first();
  if ((res.meta?.changes || 0) === 1)
    return json(R, { success: true, should_upload: true, code: "CLAIMED", status: "UPLOADING", attempt: row.attempts, lease_expires_at: row.lease_expires_at, telegram_ref: null,
      warning: force ? "Retrying an UNKNOWN chunk may create a duplicate Telegram upload (Telegram has no idempotency key)." : undefined });
  if (row.status === "SUCCESS")
    return json(R, { success: true, should_upload: false, code: "ALREADY_UPLOADED", status: "SUCCESS", telegram_ref: row.telegram_ref });
  if (row.status === "UPLOADING")
    throw new HttpError(409, "UPLOAD_IN_PROGRESS", "Another upload of this chunk is already in progress", { status: "UPLOADING", lease_expires_at: row.lease_expires_at, should_upload: false });
  throw new HttpError(409, "UNKNOWN_UNRESOLVED", "Previous upload result is UNKNOWN. Verify it, or retry with force_retry_unknown=true accepting duplicate risk.", { status: row.status, should_upload: false });
}

async function chunkConfirm(R, deviceId, data) {
  const hash = needHash(data.chunk_hash);
  const ref = String(data.telegram_ref ?? data.telegram_file_id ?? "").trim();
  if (!ref || ref.length > 512 || !/^[\x21-\x7e]+$/.test(ref)) throw new HttpError(400, "INVALID_TELEGRAM_REF", "telegram_ref is required (1-512 printable chars, no spaces)");
  const mid = data.telegram_message_id == null ? null : needInt(data.telegram_message_id, "telegram_message_id", 0);
  const row = await getChunk(R, deviceId, hash);
  if (!row) throw new HttpError(404, "CHUNK_NOT_FOUND", "Chunk was never claimed; call /api/chunks/claim first");
  optSizeCheck(row, data);
  if (row.status === "SUCCESS") {
    if (row.telegram_ref === ref) return json(R, { success: true, confirmed: true, code: "ALREADY_UPLOADED", status: "SUCCESS" });
    throw new HttpError(409, "DUPLICATE_UPLOAD_DETECTED", "Chunk already SUCCESS with a different telegram_ref; original reference kept", { status: "SUCCESS", telegram_ref: row.telegram_ref });
  }
  const now = Date.now();
  const res = await q(R, `UPDATE chunks SET status='SUCCESS', telegram_ref=?, telegram_message_id=?, uploaded_at=?, lease_expires_at=NULL, last_error=NULL, updated_at=?
    WHERE device_id=? AND chunk_hash=? AND status!='SUCCESS'`, ref, mid, now, now, deviceId, hash).run();
  return json(R, { success: true, confirmed: (res.meta?.changes || 0) > 0, status: "SUCCESS" });
}

async function chunkMark(R, deviceId, data, target) {
  const hash = needHash(data.chunk_hash);
  const reason = optText(data.reason ?? data.error, 300);
  const row = await getChunk(R, deviceId, hash);
  if (!row) throw new HttpError(404, "CHUNK_NOT_FOUND", "Chunk was never claimed");
  if (row.status === "SUCCESS") return json(R, { success: true, changed: false, status: "SUCCESS", code: "ALREADY_UPLOADED" });
  const from = target === "UNKNOWN" ? "('PENDING','UPLOADING','FAILED','UNKNOWN')" : "('PENDING','UPLOADING','FAILED')";
  const res = await q(R, `UPDATE chunks SET status=?, last_error=?, lease_expires_at=NULL, updated_at=? WHERE device_id=? AND chunk_hash=? AND status IN ${from}`,
    target, reason, Date.now(), deviceId, hash).run();
  const cur = await q(R, "SELECT status FROM chunks WHERE device_id=? AND chunk_hash=?", deviceId, hash).first();
  return json(R, { success: true, changed: (res.meta?.changes || 0) > 0, status: cur.status });
}

async function chunkStatus(R, deviceId, data) {
  if (data.chunk_hash !== undefined) {
    const hash = needHash(data.chunk_hash);
    const row = await getChunk(R, deviceId, hash);
    return json(R, { success: true, status: row ? row.status : "MISSING", chunk: pubChunk(row) });
  }
  if (data.file_id !== undefined) {   // backward compatible with the old API (file_id -> list)
    const fileId = needId(data.file_id);
    await q(R, `UPDATE chunks SET status='UNKNOWN', lease_expires_at=NULL, last_error='Upload lease expired without confirmation', updated_at=?
      WHERE device_id=? AND file_id=? AND status='UPLOADING' AND lease_expires_at<?`, Date.now(), deviceId, fileId, Date.now()).run();
    const rows = await q(R, `SELECT * FROM chunks WHERE device_id=? AND file_id=? ORDER BY chunk_index LIMIT 5000`, deviceId, fileId).all();
    return json(R, { success: true, chunks: (rows.results || []).map(pubChunk) });
  }
  throw new HttpError(400, "INVALID_REQUEST", "chunk_hash or file_id is required");
}

/* ---------------------------------------------------------------- files */
function deriveFileStatus(f) {
  const total = f.total_chunks;
  if (!f.manifest_complete && (f.manifest_chunks || 0) < total) return f.ok > 0 || f.upl > 0 ? "PARTIAL" : "REGISTERED";
  if (f.ok === total) return "COMPLETE";
  if (f.unk > 0) return "UNKNOWN";
  if (f.failed > 0) return "FAILED";
  if (f.upl > 0) return "UPLOADING";
  if (f.ok > 0) return "PARTIAL";
  return "PENDING";
}
const FILE_AGG = `SELECT f.*, COUNT(fc.chunk_index) AS manifest_chunks,
  COALESCE(SUM(c.status='SUCCESS'),0) AS ok, COALESCE(SUM(c.status='FAILED'),0) AS failed,
  COALESCE(SUM(c.status='UNKNOWN'),0) AS unk, COALESCE(SUM(c.status='UPLOADING'),0) AS upl,
  COALESCE(SUM(c.status='PENDING'),0) AS pend
  FROM files f
  LEFT JOIN file_chunks fc ON fc.device_id=f.device_id AND fc.file_id=f.file_id
  LEFT JOIN chunks c ON c.device_id=fc.device_id AND c.chunk_hash=fc.chunk_hash`;
function fileView(f) {
  const status = deriveFileStatus(f);
  const complete = status === "COMPLETE" && f.manifest_complete === 1;
  return {
    device_id: f.device_id, file_id: f.file_id, file_name: f.file_name, size_bytes: f.size_bytes, mime_type: f.mime_type, sha256: f.sha256,
    total_chunks: f.total_chunks, manifest_complete: f.manifest_complete === 1, status,
    counts: { success: f.ok, failed: f.failed, unknown: f.unk, uploading: f.upl, pending: f.pend, missing_from_manifest: Math.max(0, f.total_chunks - f.manifest_chunks) },
    all_chunks_success: complete, can_delete_vault_copy: complete,
    created_at: f.created_at, updated_at: f.updated_at,
  };
}
async function loadFile(R, deviceId, fileId) {
  const f = await q(R, FILE_AGG + " WHERE f.device_id=? AND f.file_id=? GROUP BY f.device_id, f.file_id", deviceId, fileId).first();
  return f ? fileView(f) : null;
}

async function fileRegister(R, deviceId, data) {
  const fileId = needId(data.file_id);
  const name = optText(data.file_name, 255);
  if (!name) throw new HttpError(400, "INVALID_FILE_NAME", "file_name is required");
  const size = needInt(data.size_bytes ?? data.size, "size_bytes", 0);
  const sha = needHash(data.sha256, "sha256");
  const total = needInt(data.total_chunks, "total_chunks", 1, MAX_FILE_CHUNKS);
  const mime = optText(data.mime_type, 100);
  const old = await q(R, "SELECT sha256,size_bytes,total_chunks FROM files WHERE device_id=? AND file_id=?", deviceId, fileId).first();
  if (old && (old.sha256 !== sha || old.size_bytes !== size || old.total_chunks !== total))
    throw new HttpError(409, "FILE_CONFLICT", "file_id already registered with different sha256, size or total_chunks");
  const now = Date.now();
  await q(R, `INSERT OR IGNORE INTO files(device_id,file_id,file_name,size_bytes,mime_type,sha256,total_chunks,created_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?,?)`, deviceId, fileId, name, size, mime, sha, total, now, now).run();
  const f = await loadFile(R, deviceId, fileId);
  return json(R, { success: true, created: !old, file: f }, old ? 200 : 201);
}

async function fileManifest(R, deviceId, data) {
  const fileId = needId(data.file_id);
  const file = await q(R, "SELECT * FROM files WHERE device_id=? AND file_id=?", deviceId, fileId).first();
  if (!file) throw new HttpError(404, "FILE_NOT_FOUND", "Register the file first with /api/files/register");
  if (!Array.isArray(data.chunks) || data.chunks.length < 1 || data.chunks.length > MAX_MANIFEST_BATCH)
    throw new HttpError(400, "INVALID_CHUNKS", `chunks must be an array of 1-${MAX_MANIFEST_BATCH} items (send larger files in several batches)`);
  const seenIdx = new Set(), sizeByHash = new Map(), items = [];
  for (const c of data.chunks) {
    if (!c || typeof c !== "object") throw new HttpError(400, "INVALID_CHUNKS", "Each chunk must be an object");
    const index = needInt(c.index ?? c.chunk_index, "index", 0, file.total_chunks - 1);
    const hash = needHash(c.hash ?? c.chunk_hash, "hash");
    const offset = needInt(c.offset ?? c.chunk_offset, "offset", 0);
    const length = needInt(c.length ?? c.chunk_length ?? c.size_bytes, "length", 0);
    if (seenIdx.has(index)) throw new HttpError(400, "DUPLICATE_INDEX", `Duplicate chunk index ${index} in request`);
    seenIdx.add(index);
    if (sizeByHash.has(hash) && sizeByHash.get(hash) !== length) throw new HttpError(409, "SIZE_CONFLICT", "Same hash with different length inside manifest");
    sizeByHash.set(hash, length);
    if (offset + length > file.size_bytes) throw new HttpError(422, "MANIFEST_INCONSISTENT", `Chunk ${index} exceeds the file size`);
    items.push({ hash, index, offset, length });
  }
  const js = JSON.stringify(items);
  const sizeBad = await q(R, `SELECT c.chunk_hash FROM chunks c JOIN json_each(?) j ON c.chunk_hash=json_extract(j.value,'$.hash')
    WHERE c.device_id=? AND c.size_bytes!=json_extract(j.value,'$.length') LIMIT 1`, js, deviceId).first();
  if (sizeBad) throw new HttpError(409, "SIZE_CONFLICT", "A chunk hash already exists with a different size", { chunk_hash: sizeBad.chunk_hash });
  const mapBad = await q(R, `SELECT fc.chunk_index FROM file_chunks fc JOIN json_each(?) j ON fc.chunk_index=json_extract(j.value,'$.index')
    WHERE fc.device_id=? AND fc.file_id=? AND (fc.chunk_hash!=json_extract(j.value,'$.hash')
      OR fc.chunk_offset!=json_extract(j.value,'$.offset') OR fc.chunk_length!=json_extract(j.value,'$.length')) LIMIT 1`, js, deviceId, fileId).first();
  if (mapBad) throw new HttpError(409, "MANIFEST_CONFLICT", "Chunk index already mapped to a different hash/offset/length", { chunk_index: mapBad.chunk_index });
  const now = Date.now();
  await R.env.DB.batch([
    q(R, `INSERT OR IGNORE INTO chunks(device_id,file_id,chunk_hash,chunk_index,total_chunks,size_bytes,status,created_at,updated_at)
      SELECT ?,?,json_extract(j.value,'$.hash'),json_extract(j.value,'$.index'),?,json_extract(j.value,'$.length'),'PENDING',?,? FROM json_each(?) j`,
      deviceId, fileId, file.total_chunks, now, now, js),
    q(R, `INSERT OR IGNORE INTO file_chunks(device_id,file_id,chunk_index,chunk_hash,chunk_offset,chunk_length,created_at,updated_at)
      SELECT ?,?,json_extract(j.value,'$.index'),json_extract(j.value,'$.hash'),json_extract(j.value,'$.offset'),json_extract(j.value,'$.length'),?,? FROM json_each(?) j`,
      deviceId, fileId, now, now, js),
    q(R, "UPDATE files SET updated_at=? WHERE device_id=? AND file_id=?", now, deviceId, fileId),
  ]);
  const agg = await q(R, `SELECT COUNT(*) n, COALESCE(SUM(chunk_length),0) s FROM file_chunks WHERE device_id=? AND file_id=?`, deviceId, fileId).first();
  if (agg.n === file.total_chunks) {
    const bad = await q(R, `SELECT COUNT(*) bad FROM (SELECT chunk_offset, LAG(chunk_offset+chunk_length,1,0) OVER (ORDER BY chunk_index) AS expected
      FROM file_chunks WHERE device_id=? AND file_id=?) WHERE chunk_offset!=expected`, deviceId, fileId).first();
    if (bad.bad > 0 || agg.s !== file.size_bytes) {
      await q(R, "DELETE FROM file_chunks WHERE device_id=? AND file_id=?", deviceId, fileId).run();
      // drop the never-used PENDING rows this bad manifest created, so a corrected manifest is not blocked by wrong sizes
      await q(R, `DELETE FROM chunks WHERE device_id=? AND status='PENDING' AND attempts=0
        AND chunk_hash IN (SELECT json_extract(value,'$.hash') FROM json_each(?))
        AND NOT EXISTS (SELECT 1 FROM file_chunks fc WHERE fc.device_id=chunks.device_id AND fc.chunk_hash=chunks.chunk_hash)`, deviceId, js).run();
      throw new HttpError(422, "MANIFEST_INCONSISTENT", "Chunks are not contiguous or their total length differs from file size; manifest was discarded, resend it");
    }
    await q(R, "UPDATE files SET manifest_complete=1, updated_at=? WHERE device_id=? AND file_id=?", Date.now(), deviceId, fileId).run();
  }
  return json(R, { success: true, registered_chunks: agg.n, total_chunks: file.total_chunks, manifest_complete: agg.n === file.total_chunks, file: await loadFile(R, deviceId, fileId) });
}

async function fileStatus(R, deviceId, data) {
  const fileId = needId(data.file_id);
  const file = await loadFile(R, deviceId, fileId);
  if (!file) throw new HttpError(404, "FILE_NOT_FOUND", "File is not registered");
  await q(R, `UPDATE chunks SET status='UNKNOWN', lease_expires_at=NULL, last_error='Upload lease expired without confirmation', updated_at=?
    WHERE device_id=? AND status='UPLOADING' AND lease_expires_at<? AND chunk_hash IN (SELECT chunk_hash FROM file_chunks WHERE device_id=? AND file_id=?)`,
    Date.now(), deviceId, Date.now(), deviceId, fileId).run();
  const rows = await q(R, `SELECT fc.chunk_index, fc.chunk_hash, fc.chunk_offset, fc.chunk_length, c.status, c.telegram_ref
    FROM file_chunks fc JOIN chunks c ON c.device_id=fc.device_id AND c.chunk_hash=fc.chunk_hash
    WHERE fc.device_id=? AND fc.file_id=? ORDER BY fc.chunk_index LIMIT ${MAX_FILE_CHUNKS}`, deviceId, fileId).all();
  return json(R, { success: true, file: await loadFile(R, deviceId, fileId), chunks: rows.results || [] });
}

/* -------------------------------------------------------------- devices */
function deviceStatus(d) {
  if (d.is_blocked) return "BLOCKED";
  return d.last_seen_at >= Date.now() - ACTIVE_WINDOW_MS ? "ACTIVE" : "INACTIVE";
}
async function deviceRegister(R, deviceId, data) {
  const name = optText(data.device_name, 100), ver = optText(data.app_version, 40);
  await q(R, "UPDATE devices SET device_name=COALESCE(?,device_name), app_version=COALESCE(?,app_version), updated_at=? WHERE device_id=?", name, ver, Date.now(), deviceId).run();
  const d = await q(R, "SELECT * FROM devices WHERE device_id=?", deviceId).first();
  return json(R, { success: true, device: { device_id: d.device_id, device_name: d.device_name, app_version: d.app_version, status: deviceStatus(d), first_seen_at: d.first_seen_at, last_seen_at: d.last_seen_at } });
}
async function deviceHeartbeat(R, deviceId) {
  return json(R, { success: true, status: "ACTIVE", server_time: Date.now() });
}
async function deviceStatusApi(R, deviceId) {
  const d = await q(R, "SELECT * FROM devices WHERE device_id=?", deviceId).first();
  const c = await q(R, `SELECT COUNT(*) total, COALESCE(SUM(status='SUCCESS'),0) success, COALESCE(SUM(status='FAILED'),0) failed, COALESCE(SUM(status='UNKNOWN'),0) unknown FROM chunks WHERE device_id=?`, deviceId).first();
  const f = await q(R, "SELECT COUNT(*) n FROM files WHERE device_id=?", deviceId).first();
  return json(R, { success: true, status: deviceStatus(d), device_name: d.device_name, first_seen_at: d.first_seen_at, last_seen_at: d.last_seen_at, files: f.n, chunks: c, server_time: Date.now() });
}

const API_ROUTES = {
  "/api/chunks/check": chunkCheck,
  "/api/chunks/claim": chunkClaim,
  "/api/chunks/confirm": chunkConfirm,
  "/api/chunks/unknown": (R, d, data) => chunkMark(R, d, data, "UNKNOWN"),
  "/api/chunks/fail": (R, d, data) => chunkMark(R, d, data, "FAILED"),
  "/api/chunks/status": chunkStatus,
  "/api/files/register": fileRegister,
  "/api/files/manifest": fileManifest,
  "/api/files/status": fileStatus,
  "/api/device/register": deviceRegister,
  "/api/device/heartbeat": (R, d) => deviceHeartbeat(R, d),
  "/api/device/status": (R, d) => deviceStatusApi(R, d),
};

/* ----------------------------------------------------------- activation */
async function activate(R) {
  await rateLimit(R, "act:" + R.ip, 30, 60000, "RL_ACTIVATE");
  if (!tokenConfigured(R.env)) throw new HttpError(500, "SERVER_MISCONFIGURED", "Server secret is not configured");
  const data = await readJson(R);
  const code = String(data.code || "").trim().toUpperCase();
  const deviceId = String(data.device_id || "").trim();
  if (!code || !deviceId || deviceId.length > 200) throw new HttpError(400, "INVALID_REQUEST", "code and device_id required");
  const row = await q(R, "SELECT * FROM activation_codes WHERE code=?", code).first();
  if (!row) throw new HttpError(404, "INVALID_CODE", "Invalid activation code");
  if (row.is_revoked) throw new HttpError(403, "CODE_REVOKED", "Activation code revoked");
  if (row.expires_at && row.expires_at <= Date.now()) throw new HttpError(403, "CODE_EXPIRED", "Activation code expired");
  if (row.device_id && row.device_id !== deviceId) throw new HttpError(409, "CODE_USED", "Code already used on another device");
  const now = Date.now();
  const blocked = await q(R, "SELECT is_blocked FROM devices WHERE device_id=?", deviceId).first();
  if (blocked && blocked.is_blocked) throw new HttpError(403, "DEVICE_BLOCKED", "This device is blocked");
  await q(R, "UPDATE activation_codes SET device_id=?, activated_at=COALESCE(activated_at, ?) WHERE code=?", deviceId, now, code).run();
  await q(R, "INSERT OR IGNORE INTO devices(device_id,device_name,first_seen_at,last_seen_at,created_at,updated_at) VALUES(?,?,?,?,?,?)",
    deviceId, optText(data.device_name, 100), now, now, now, now).run();
  R.deviceId = deviceId;
  const token = await signToken({ code, device_id: deviceId, exp: Math.floor(now / 1000) + 2592000 }, R.env.TOKEN_SECRET);
  return json(R, { success: true, message: "Activation successful", token, expires_in: 2592000 });
}
async function verifyLicense(R) {
  await rateLimit(R, "act:" + R.ip, 30, 60000, "RL_ACTIVATE");
  if (!tokenConfigured(R.env)) throw new HttpError(500, "SERVER_MISCONFIGURED", "Server secret is not configured");
  const data = await readJson(R);
  const code = String(data.code || "").trim().toUpperCase();
  const deviceId = String(data.device_id || "").trim();
  const row = await q(R, "SELECT * FROM activation_codes WHERE code=?", code).first();
  const dev = await q(R, "SELECT is_blocked FROM devices WHERE device_id=?", deviceId).first();
  const valid = !!row && !row.is_revoked && (!row.expires_at || row.expires_at > Date.now()) && row.device_id === deviceId && !!row.activated_at && !(dev && dev.is_blocked);
  if (!valid) throw new HttpError(403, "LICENSE_INVALID", "License invalid, expired, or revoked");
  R.deviceId = deviceId;
  const token = await signToken({ code, device_id: deviceId, exp: Math.floor(Date.now() / 1000) + 2592000 }, R.env.TOKEN_SECRET);
  return json(R, { success: true, valid: true, token });
}

/* ---------------------------------------------------------------- admin */
function chunkFilter(sp) {
  const w = [], p = [];
  const s = (sp.get("q") || "").trim().slice(0, 200);
  if (s) {
    const l = likeArg(s);
    w.push("(c.device_id LIKE ? ESCAPE '\\' OR c.chunk_hash LIKE ? ESCAPE '\\' OR c.file_id LIKE ? ESCAPE '\\' OR c.telegram_ref LIKE ? ESCAPE '\\')");
    p.push(l, l, l, l);
  }
  const st = (sp.get("status") || "").toUpperCase();
  if (STATUSES.includes(st)) { w.push("c.status=?"); p.push(st); }
  const dev = sp.get("device_id"); if (dev) { w.push("c.device_id=?"); p.push(dev.slice(0, 200)); }
  const fid = sp.get("file_id"); if (fid) { w.push("c.file_id=?"); p.push(fid.slice(0, 128)); }
  const from = msParam(sp, "from"), to = msParam(sp, "to");
  if (from != null) { w.push("c.updated_at>=?"); p.push(from); }
  if (to != null) { w.push("c.updated_at<?"); p.push(to); }
  return { where: w.length ? " WHERE " + w.join(" AND ") : "", params: p };
}
async function listChunks(R, sp, limit, offset) {
  await expireAllStale(R);
  const f = chunkFilter(sp);
  const total = (await q(R, "SELECT COUNT(*) n FROM chunks c" + f.where, ...f.params).first()).n;
  const rows = await q(R, `SELECT c.*, d.device_name FROM chunks c LEFT JOIN devices d ON d.device_id=c.device_id${f.where}
    ORDER BY c.updated_at DESC, c.id DESC LIMIT ? OFFSET ?`, ...f.params, limit, offset).all();
  return { total, rows: rows.results || [] };
}
function deviceFilter(sp) {
  const w = [], p = [];
  const s = (sp.get("q") || "").trim().slice(0, 200);
  if (s) { const l = likeArg(s); w.push("(d.device_id LIKE ? ESCAPE '\\' OR d.device_name LIKE ? ESCAPE '\\')"); p.push(l, l); }
  const st = (sp.get("status") || "").toUpperCase(), cut = Date.now() - ACTIVE_WINDOW_MS;
  if (st === "BLOCKED") w.push("d.is_blocked=1");
  else if (st === "ACTIVE") { w.push("d.is_blocked=0 AND d.last_seen_at>=?"); p.push(cut); }
  else if (st === "INACTIVE") { w.push("d.is_blocked=0 AND d.last_seen_at<?"); p.push(cut); }
  return { where: w.length ? " WHERE " + w.join(" AND ") : "", params: p };
}
async function listDevices(R, sp, limit, offset) {
  const f = deviceFilter(sp);
  const total = (await q(R, "SELECT COUNT(*) n FROM devices d" + f.where, ...f.params).first()).n;
  const rows = await q(R, `SELECT d.*, (SELECT COUNT(*) FROM files x WHERE x.device_id=d.device_id) AS files,
      COUNT(c.id) AS chunks, COALESCE(SUM(c.status='SUCCESS'),0) AS success, COALESCE(SUM(c.status='FAILED'),0) AS failed
    FROM devices d LEFT JOIN chunks c ON c.device_id=d.device_id${f.where}
    GROUP BY d.device_id ORDER BY d.last_seen_at DESC LIMIT ? OFFSET ?`, ...f.params, limit, offset).all();
  return { total, rows: (rows.results || []).map(d => ({ ...d, is_blocked: d.is_blocked === 1, status: deviceStatus(d) })) };
}
function fileFilter(sp) {
  const w = [], p = [];
  const s = (sp.get("q") || "").trim().slice(0, 200);
  if (s) { const l = likeArg(s); w.push("(f.device_id LIKE ? ESCAPE '\\' OR f.file_id LIKE ? ESCAPE '\\' OR f.file_name LIKE ? ESCAPE '\\' OR f.sha256 LIKE ? ESCAPE '\\')"); p.push(l, l, l, l); }
  const dev = sp.get("device_id"); if (dev) { w.push("f.device_id=?"); p.push(dev.slice(0, 200)); }
  const from = msParam(sp, "from"), to = msParam(sp, "to");
  if (from != null) { w.push("f.created_at>=?"); p.push(from); }
  if (to != null) { w.push("f.created_at<?"); p.push(to); }
  return { where: w.length ? " WHERE " + w.join(" AND ") : "", params: p };
}
const FILE_STATUS_SQL = `CASE
  WHEN manifest_complete=0 AND manifest_chunks<total_chunks THEN (CASE WHEN ok>0 OR upl>0 THEN 'PARTIAL' ELSE 'REGISTERED' END)
  WHEN ok=total_chunks THEN 'COMPLETE' WHEN unk>0 THEN 'UNKNOWN' WHEN failed>0 THEN 'FAILED' WHEN upl>0 THEN 'UPLOADING'
  WHEN ok>0 THEN 'PARTIAL' ELSE 'PENDING' END`;
const FILE_STATUSES = ["REGISTERED", "PENDING", "UPLOADING", "PARTIAL", "COMPLETE", "FAILED", "UNKNOWN"];
async function listFiles(R, sp, limit, offset) {
  await expireAllStale(R);
  const f = fileFilter(sp);
  const st = (sp.get("status") || "").toUpperCase();
  const stW = FILE_STATUSES.includes(st) ? " WHERE fs=?" : "";
  const stP = stW ? [st] : [];
  const base = `(SELECT *, ${FILE_STATUS_SQL} AS fs FROM (${FILE_AGG}${f.where} GROUP BY f.device_id, f.file_id))`;
  const total = (await q(R, `SELECT COUNT(*) n FROM ${base}${stW}`, ...f.params, ...stP).first()).n;
  const rows = await q(R, `SELECT * FROM ${base}${stW} ORDER BY created_at DESC LIMIT ? OFFSET ?`, ...f.params, ...stP, limit, offset).all();
  return { total, rows: (rows.results || []).map(fileView) };
}

const dayIso = (ms, tzMs) => new Date(ms + tzMs).toISOString().slice(0, 10);
async function overview(R, sp) {
  await expireAllStale(R);
  const tz = Math.max(-840, Math.min(840, parseInt(sp.get("tz") || "0", 10) || 0)) * 60000;
  const now = Date.now();
  let dayStart = msParam(sp, "day_start");
  if (dayStart == null) dayStart = Math.floor((now + tz) / DAY) * DAY - tz;
  let from = msParam(sp, "from"), to = msParam(sp, "to");
  if (from == null) from = dayStart - 6 * DAY;
  if (to == null) to = dayStart + DAY;
  if (to <= from || to - from > 366 * DAY) throw new HttpError(400, "INVALID_RANGE", "Date range must be 1-366 days");
  const dev = (sp.get("device_id") || "").slice(0, 200);
  const dw = dev ? " AND device_id=?" : "", dp = dev ? [dev] : [];
  const dw1 = dev ? " WHERE device_id=?" : "";
  const [tot, devs, files, up, daily, failed, perDev] = await Promise.all([
    q(R, `SELECT COUNT(*) total, COALESCE(SUM(status='SUCCESS'),0) success, COALESCE(SUM(status='UPLOADING'),0) uploading,
      COALESCE(SUM(status='FAILED'),0) failed, COALESCE(SUM(status='UNKNOWN'),0) unknown, COALESCE(SUM(status='PENDING'),0) pending,
      COALESCE(SUM(CASE WHEN status='SUCCESS' THEN size_bytes END),0) stored FROM chunks${dw1}`, ...dp).first(),
    q(R, `SELECT COUNT(*) total, COALESCE(SUM(is_blocked=0 AND last_seen_at>=?),0) active FROM devices${dev ? " WHERE device_id=?" : ""}`, now - ACTIVE_WINDOW_MS, ...dp).first(),
    q(R, `SELECT COUNT(*) n FROM files${dw1}`, ...dp).first(),
    q(R, `SELECT COALESCE(SUM(uploaded_at>=? AND uploaded_at<?),0) today, COALESCE(SUM(uploaded_at>=? AND uploaded_at<?),0) yesterday,
      COALESCE(SUM(uploaded_at>=? AND uploaded_at<?),0) last7, COALESCE(SUM(uploaded_at>=? AND uploaded_at<?),0) prev7
      FROM chunks WHERE status='SUCCESS' AND uploaded_at IS NOT NULL${dw}`,
      dayStart, dayStart + DAY, dayStart - DAY, dayStart, dayStart - 6 * DAY, dayStart + DAY, dayStart - 13 * DAY, dayStart - 6 * DAY, ...dp).first(),
    q(R, `SELECT strftime('%Y-%m-%d',(uploaded_at+?)/1000,'unixepoch') d, COUNT(*) n, COALESCE(SUM(size_bytes),0) bytes FROM chunks
      WHERE status='SUCCESS' AND uploaded_at>=? AND uploaded_at<?${dw} GROUP BY d`, tz, from, to, ...dp).all(),
    q(R, `SELECT strftime('%Y-%m-%d',(updated_at+?)/1000,'unixepoch') d, COUNT(*) n FROM chunks
      WHERE status='FAILED' AND updated_at>=? AND updated_at<?${dw} GROUP BY d`, tz, from, to, ...dp).all(),
    q(R, `SELECT c.device_id, d.device_name, COUNT(*) total, COALESCE(SUM(c.status='SUCCESS'),0) success, COALESCE(SUM(c.status='FAILED'),0) failed,
      COALESCE(SUM(CASE WHEN c.status='SUCCESS' THEN c.size_bytes END),0) bytes
      FROM chunks c LEFT JOIN devices d ON d.device_id=c.device_id WHERE c.updated_at>=? AND c.updated_at<?${dev ? " AND c.device_id=?" : ""}
      GROUP BY c.device_id ORDER BY total DESC LIMIT 10`, from, to, ...dp).all(),
  ]);
  const dm = new Map((daily.results || []).map(r => [r.d, r])), fm = new Map((failed.results || []).map(r => [r.d, r.n]));
  const series = [];
  for (let t = from; t < to; t += DAY) {
    const d = dayIso(t, tz), r = dm.get(d);
    series.push({ date: d, success: r ? r.n : 0, failed: fm.get(d) || 0, bytes: r ? r.bytes : 0 });
  }
  return {
    success: true, range: { from, to, day_start: dayStart },
    stats: { devices_total: devs.total, devices_active: devs.active, files_total: files.n, chunks_total: tot.total, chunks_success: tot.success,
      chunks_uploading: tot.uploading, chunks_failed: tot.failed, chunks_unknown: tot.unknown, chunks_pending: tot.pending, stored_bytes: tot.stored,
      uploads_today: up.today, uploads_yesterday: up.yesterday, uploads_7d: up.last7, uploads_prev_7d: up.prev7 },
    series, per_device: perDev.results || [],
    distribution: { PENDING: tot.pending, UPLOADING: tot.uploading, SUCCESS: tot.success, FAILED: tot.failed, UNKNOWN: tot.unknown },
  };
}

async function health(R) {
  const out = { success: true, version: VERSION, time: Date.now(), worker: { ok: true, colo: R.request.cf?.colo || null },
    config: { admin_secret_set: !!R.env.ADMIN_SECRET, token_secret_ok: tokenConfigured(R.env), license_check: R.env.LICENSE_CHECK === "off" ? "off" : "local" }, db: { ok: false } };
  const t0 = Date.now();
  try {
    await q(R, "SELECT 1 AS ok").first();
    out.db.ok = true; out.db.latency_ms = Date.now() - t0;
    const names = new Set(((await q(R, "SELECT name FROM sqlite_master WHERE type='table'").all()).results || []).map(r => r.name));
    out.db.missing_tables = REQUIRED_TABLES.filter(t => !names.has(t));
    if (out.db.missing_tables.length) out.db.ok = false;
    else {
      const c = {};
      for (const t of ["devices", "chunks", "files", "file_chunks", "api_logs", "admin_logs"]) c[t] = (await q(R, `SELECT COUNT(*) n FROM ${t}`).first()).n;
      out.db.counts = c;
      const last = await q(R, "SELECT MAX(created_at) t FROM api_logs WHERE status_code<400").first();
      out.api = { last_success_at: last.t };
      const since = Date.now() - DAY;
      const s = await q(R, `SELECT COUNT(*) total, COALESCE(SUM(status_code<400),0) ok, COALESCE(SUM(status_code>=400 AND status_code<500),0) client_err,
        COALESCE(SUM(status_code>=500),0) server_err FROM api_logs WHERE created_at>=?`, since).first();
      out.api.last_24h = s;
      out.api.recent_errors = (await q(R, "SELECT created_at,method,path,device_id,status_code,error_code,error_message FROM api_logs WHERE status_code>=400 ORDER BY id DESC LIMIT 15").all()).results || [];
      out.db.query_errors = (await q(R, "SELECT created_at,path,error_code,error_message FROM api_logs WHERE status_code>=500 ORDER BY id DESC LIMIT 10").all()).results || [];
    }
  } catch (e) { out.db.ok = false; out.db.error = clip(e && e.message, 300); }
  return out;
}

const EXPORTS = {
  chunks: { cols: ["device_id", "file_id", "chunk_hash", "chunk_index", "total_chunks", "size_bytes", "status", "telegram_ref", "telegram_message_id", "attempts", "last_error", "uploaded_at", "created_at", "updated_at"] },
  files: { cols: ["device_id", "file_id", "file_name", "size_bytes", "mime_type", "sha256", "total_chunks", "status", "created_at", "updated_at"] },
  devices: { cols: ["device_id", "device_name", "status", "files", "chunks", "success", "failed", "first_seen_at", "last_seen_at"] },
  admin_logs: { cols: ["created_at", "action", "actor", "ip", "detail", "success"] },
  api_logs: { cols: ["created_at", "method", "path", "device_id", "status_code", "duration_ms", "error_code", "error_message"] },
};
function toCsv(cols, rows) {
  const e = v => {
    if (v == null) return "";
    let s = String(v);
    if (typeof v === "string" && /^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  };
  return "\uFEFF" + [cols.join(","), ...rows.map(r => cols.map(c => e(r[c])).join(","))].join("\r\n");
}
async function exportData(R, sp) {
  const type = sp.get("type") || "chunks", fmt = sp.get("format") === "json" ? "json" : "csv";
  const spec = EXPORTS[type];
  if (!spec) throw new HttpError(400, "INVALID_TYPE", "type must be one of " + Object.keys(EXPORTS).join(", "));
  let rows;
  if (type === "chunks") rows = (await listChunks(R, sp, 50000, 0)).rows;
  else if (type === "files") rows = (await listFiles(R, sp, 50000, 0)).rows;
  else if (type === "devices") rows = (await listDevices(R, sp, 50000, 0)).rows;
  else rows = (await q(R, `SELECT * FROM ${type} ORDER BY id DESC LIMIT 50000`).all()).results || [];
  rows = rows.map(r => Object.fromEntries(spec.cols.map(c => [c, r[c] ?? null])));
  adminLog(R, "EXPORT", `${type}.${fmt} rows=${rows.length}`);
  const body = fmt === "json" ? JSON.stringify({ type, exported_at: Date.now(), count: rows.length, rows }, null, 2) : toCsv(spec.cols, rows);
  return new Response(body, { headers: baseHeaders(R, {
    "Content-Type": fmt === "json" ? "application/json; charset=utf-8" : "text/csv; charset=utf-8",
    "Content-Disposition": `attachment; filename="syncora-${type}-${new Date().toISOString().slice(0, 10)}.${fmt}"` }) });
}

async function adminApi(R, sub, sp) {
  const m = R.request.method;
  if (sub === "login") {
    if (m !== "POST") throw new HttpError(405, "METHOD_NOT_ALLOWED", "POST required");
    if (!R.env.ADMIN_SECRET) throw new HttpError(503, "ADMIN_NOT_CONFIGURED", "ADMIN_SECRET is not configured");
    await rateLimit(R, "login:" + R.ip, 10, 15 * 60000);
    const data = await readJson(R, 4096);
    R.actor = "session";
    if (!(await secureEqual(String(data.secret || ""), R.env.ADMIN_SECRET))) {
      adminLog(R, "LOGIN_FAIL", "wrong secret", 0);
      throw new HttpError(401, "INVALID_CREDENTIALS", "Wrong admin secret");
    }
    const raw = b64url(crypto.getRandomValues(new Uint8Array(32)));
    const now = Date.now();
    await q(R, "DELETE FROM admin_sessions WHERE expires_at<?", now).run();
    await q(R, "INSERT INTO admin_sessions(token_hash,ip,created_at,expires_at) VALUES(?,?,?,?)", await sha256Raw(raw), R.ip, now, now + SESSION_MS).run();
    adminLog(R, "LOGIN_OK", "");
    return json(R, { success: true }, 200, { "Set-Cookie": `syn_sess=${raw}; Path=/admin; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_MS / 1000}` });
  }
  const write = m === "POST";
  R.actor = await requireAdmin(R, { write });
  if (sub === "logout") {
    const sid = parseCookies(R.request.headers.get("Cookie")).syn_sess;
    if (sid) await q(R, "DELETE FROM admin_sessions WHERE token_hash=?", await sha256Raw(sid)).run();
    adminLog(R, "LOGOUT", "");
    return json(R, { success: true }, 200, { "Set-Cookie": "syn_sess=; Path=/admin; HttpOnly; Secure; SameSite=Strict; Max-Age=0" });
  }
  if (sub === "session") return json(R, { success: true, authenticated: true, via: R.actor, version: VERSION });
  if (sub === "overview") return json(R, await overview(R, sp));
  if (sub === "health") return json(R, await health(R));
  if (sub === "export") return await exportData(R, sp);
  if (sub === "chunks") {
    const { page, size, offset } = pageParams(sp);
    const r = await listChunks(R, sp, size, offset);
    return json(R, { success: true, total: r.total, page, page_size: size, chunks: r.rows });
  }
  if (sub === "chunk") {
    const dev = sp.get("device_id") || "", hash = (sp.get("chunk_hash") || "").toLowerCase();
    const row = await q(R, "SELECT c.*, d.device_name FROM chunks c LEFT JOIN devices d ON d.device_id=c.device_id WHERE c.device_id=? AND c.chunk_hash=?", dev, hash).first();
    if (!row) throw new HttpError(404, "NOT_FOUND", "Chunk not found");
    const files = (await q(R, `SELECT f.file_id, f.file_name, fc.chunk_index, fc.chunk_offset, fc.chunk_length FROM file_chunks fc
      JOIN files f ON f.device_id=fc.device_id AND f.file_id=fc.file_id WHERE fc.device_id=? AND fc.chunk_hash=?`, dev, hash).all()).results || [];
    return json(R, { success: true, chunk: row, files });
  }
  if (sub === "chunk/mark-failed") {
    if (!write) throw new HttpError(405, "METHOD_NOT_ALLOWED", "POST required");
    const d = await readJson(R, 4096);
    const res = await q(R, `UPDATE chunks SET status='FAILED', last_error='Marked FAILED by admin (UNKNOWN resolved: retry allowed)', updated_at=?
      WHERE device_id=? AND chunk_hash=? AND status='UNKNOWN'`, Date.now(), String(d.device_id || ""), needHash(d.chunk_hash)).run();
    adminLog(R, "CHUNK_MARK_FAILED", `${d.device_id} ${d.chunk_hash}`, (res.meta?.changes || 0) > 0 ? 1 : 0);
    return json(R, { success: true, changed: (res.meta?.changes || 0) > 0 });
  }
  if (sub === "files") {
    const { page, size, offset } = pageParams(sp);
    const r = await listFiles(R, sp, size, offset);
    return json(R, { success: true, total: r.total, page, page_size: size, files: r.rows });
  }
  if (sub === "file") {
    const dev = sp.get("device_id") || "", fid = sp.get("file_id") || "";
    const file = await loadFile(R, dev, fid);
    if (!file) throw new HttpError(404, "NOT_FOUND", "File not found");
    const rows = (await q(R, `SELECT fc.chunk_index, fc.chunk_hash, fc.chunk_offset, fc.chunk_length, c.status, c.telegram_ref
      FROM file_chunks fc JOIN chunks c ON c.device_id=fc.device_id AND c.chunk_hash=fc.chunk_hash WHERE fc.device_id=? AND fc.file_id=? ORDER BY fc.chunk_index LIMIT 5000`, dev, fid).all()).results || [];
    return json(R, { success: true, file, chunks: rows });
  }
  if (sub === "devices") {
    const { page, size, offset } = pageParams(sp);
    const r = await listDevices(R, sp, size, offset);
    return json(R, { success: true, total: r.total, page, page_size: size, devices: r.rows });
  }
  if (sub === "device/block" || sub === "device/unblock") {
    if (!write) throw new HttpError(405, "METHOD_NOT_ALLOWED", "POST required");
    const d = await readJson(R, 4096), block = sub === "device/block";
    const res = await q(R, "UPDATE devices SET is_blocked=?, blocked_reason=?, updated_at=? WHERE device_id=?",
      block ? 1 : 0, block ? optText(d.reason, 200) : null, Date.now(), String(d.device_id || "")).run();
    adminLog(R, block ? "DEVICE_BLOCK" : "DEVICE_UNBLOCK", String(d.device_id || ""), (res.meta?.changes || 0) > 0 ? 1 : 0);
    if ((res.meta?.changes || 0) === 0) throw new HttpError(404, "NOT_FOUND", "Device not found");
    return json(R, { success: true });
  }
  if (sub === "logs") {
    const kind = sp.get("kind") || "admin", { page, size, offset } = pageParams(sp, 50);
    let total, rows;
    if (kind === "admin") {
      total = (await q(R, "SELECT COUNT(*) n FROM admin_logs").first()).n;
      rows = (await q(R, "SELECT * FROM admin_logs ORDER BY id DESC LIMIT ? OFFSET ?", size, offset).all()).results;
    } else {
      const w = kind === "errors" ? " WHERE status_code>=400" : "";
      total = (await q(R, "SELECT COUNT(*) n FROM api_logs" + w).first()).n;
      rows = (await q(R, "SELECT * FROM api_logs" + w + " ORDER BY id DESC LIMIT ? OFFSET ?", size, offset).all()).results;
    }
    return json(R, { success: true, kind, total, page, page_size: size, logs: rows || [] });
  }
  // ---- activation codes (existing feature, unchanged behaviour)
  if (sub === "generate") {
    if (!write) throw new HttpError(405, "METHOD_NOT_ALLOWED", "POST required");
    const data = await readJson(R, 4096);
    const count = Math.max(1, Math.min(100, Number(data.count || 1)));
    const days = data.days === null ? null : Math.max(1, Math.min(3650, Number(data.days || 30)));
    const codes = [];
    for (let i = 0; i < count; i++) {
      for (let attempt = 0; attempt < 5; attempt++) {
        const code = randomCode();
        try {
          await q(R, "INSERT INTO activation_codes(code,expires_at,is_revoked,created_at) VALUES(?,?,0,?)", code, days === null ? null : Date.now() + days * DAY, Date.now()).run();
          codes.push(code); break;
        } catch {}
      }
    }
    adminLog(R, "CODE_GENERATE", `count=${codes.length} days=${days === null ? "lifetime" : days}`);
    return json(R, { success: true, codes });
  }
  if (sub === "revoke") {
    if (!write) throw new HttpError(405, "METHOD_NOT_ALLOWED", "POST required");
    const data = await readJson(R, 4096);
    const code = String(data.code || "").trim().toUpperCase();
    if (!code) throw new HttpError(400, "INVALID_REQUEST", "code required");
    const res = await q(R, "UPDATE activation_codes SET is_revoked=1 WHERE code=?", code).run();
    adminLog(R, "CODE_REVOKE", code, (res.meta?.changes || 0) > 0 ? 1 : 0);
    return json(R, { success: true, changes: res.meta?.changes || 0 });
  }
  if (sub === "codes") {
    const rows = await q(R, "SELECT code,expires_at,device_id,activated_at,is_revoked,created_at FROM activation_codes ORDER BY created_at DESC LIMIT 300").all();
    return json(R, { success: true, codes: rows.results || [] });
  }
  throw new HttpError(404, "NOT_FOUND", "Endpoint not found");
}

/* ----------------------------------------------------------------- main */
function dashboardResponse(R, html) {
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(16)));
  return new Response(String(html).replaceAll("{{NONCE}}", nonce), { headers: baseHeaders(R, {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
  }) });
}

async function route(R, dashboardHtml) {
  const { request, path } = R;
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: baseHeaders(R) });
  if (path === "/" && request.method === "GET") return json(R, { success: true, service: "Syncora Chunk Manager", version: VERSION, status: "running" });
  if (!R.env.DB) throw new HttpError(500, "SERVER_MISCONFIGURED", "D1 binding DB is missing");
  if (path === "/admin" && request.method === "GET") { await adminNetworkGuard(R); return dashboardResponse(R, dashboardHtml); }
  if (path === "/activate" && request.method === "POST") return await activate(R);
  if (path === "/verify" && request.method === "POST") return await verifyLicense(R);
  if (path.startsWith("/api/")) {
    const h = API_ROUTES[path];
    if (!h) throw new HttpError(404, "NOT_FOUND", "Endpoint not found");
    if (request.method !== "POST") throw new HttpError(405, "METHOD_NOT_ALLOWED", "POST with a JSON body is required");
    const deviceId = await requireDevice(R);
    const data = await readJson(R);
    return await h(R, deviceId, data);
  }
  if (path.startsWith("/admin/")) {
    await adminNetworkGuard(R);
    let sub = path.slice(7);
    if (sub.startsWith("api/")) sub = sub.slice(4);   // legacy paths (/admin/generate ...) work too
    return await adminApi(R, sub, new URL(request.url).searchParams);
  }
  throw new HttpError(404, "NOT_FOUND", "Endpoint not found");
}

async function handle(request, env, execCtx, dashboardHtml) {
  const started = Date.now();
  const url = new URL(request.url);
  const R = { request, env, execCtx, path: url.pathname.replace(/\/+$/, "") || "/", ip: request.headers.get("CF-Connecting-IP") || "unknown", deviceId: null, actor: null };
  let res, err = null;
  try { res = await route(R, dashboardHtml); }
  catch (e) {
    if (e instanceof HttpError) {
      err = e;
      res = json(R, { success: false, code: e.code, error: e.message, ...Object.fromEntries(Object.entries(e.extra).filter(([k]) => k !== "headers")) }, e.status, e.extra.headers || {});
    } else {
      err = new HttpError(500, "INTERNAL_ERROR", clip(e && e.message, 300));
      res = json(R, { success: false, code: "INTERNAL_ERROR", error: "Internal server error" }, 500);
    }
  }
  if (env.DB && (R.path.startsWith("/api/") || R.path === "/activate" || R.path === "/verify")) {
    bg(R, q(R, "INSERT INTO api_logs(created_at,method,path,device_id,status_code,duration_ms,error_code,error_message) VALUES(?,?,?,?,?,?,?,?)",
      started, request.method, R.path.slice(0, 100), R.deviceId, res.status, Date.now() - started, err ? err.code : null, err ? clip(err.message, 300) : null).run()
      .then(() => { if (Math.random() < 0.01) return q(R, "DELETE FROM api_logs WHERE created_at<?", Date.now() - 30 * DAY).run(); }));
  }
  return res;
}

// Optional cron (wrangler [triggers] crons): resolves expired claims to UNKNOWN and prunes old rows.
async function scheduled(env) {
  if (!env.DB) return;
  const R = { env }, now = Date.now();
  await expireAllStale(R);
  await q(R, "DELETE FROM api_logs WHERE created_at<?", now - 30 * DAY).run();
  await q(R, "DELETE FROM admin_logs WHERE created_at<?", now - 365 * DAY).run();
  await q(R, "DELETE FROM admin_sessions WHERE expires_at<?", now).run();
  await q(R, "DELETE FROM rate_limits WHERE expires_at<?", now).run();
}

const DASHBOARD_HTML = "<!doctype html>\n<html lang=\"bn\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<meta name=\"robots\" content=\"noindex,nofollow\">\n<title>Syncora Admin</title>\n<style>\n:root{--bg:#f3f5f9;--card:#fff;--text:#0f172a;--muted:#64748b;--line:#e2e8f0;--side:#0f172a;--sidetext:#cbd5e1;--primary:#4f46e5;--primary2:#4338ca;\n--pending:#64748b;--uploading:#0ea5e9;--success:#16a34a;--failed:#dc2626;--unknown:#d97706;--shadow:0 1px 2px rgba(15,23,42,.06),0 4px 14px rgba(15,23,42,.05)}\n:root[data-theme=dark]{--bg:#0b1020;--card:#141a2e;--text:#e5e9f5;--muted:#8b97b5;--line:#232b45;--side:#080c18;--shadow:none}\n*{box-sizing:border-box}html,body{margin:0}\nbody{background:var(--bg);color:var(--text);font:15px/1.55 system-ui,-apple-system,\"Segoe UI\",\"Noto Sans Bengali\",Roboto,sans-serif}\nbutton,input,select{font:inherit;color:inherit}\n.hidden{display:none!important}\n.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px}\n/* layout */\n#app{display:flex;min-height:100vh}\n#side{width:240px;background:var(--side);color:var(--sidetext);padding:18px 12px;position:fixed;inset:0 auto 0 0;display:flex;flex-direction:column;gap:4px;transition:transform .25s;z-index:30}\n#side .brand{display:flex;align-items:center;gap:10px;color:#fff;font-weight:700;font-size:18px;padding:6px 10px 18px}\n#side .logo{width:34px;height:34px;border-radius:10px;background:linear-gradient(135deg,#6366f1,#22d3ee);display:grid;place-items:center;font-weight:800}\n.nav{display:flex;align-items:center;gap:10px;width:100%;padding:10px 12px;border:0;border-radius:10px;background:transparent;color:inherit;cursor:pointer;text-align:left;transition:.15s}\n.nav:hover{background:rgba(255,255,255,.07)}\n.nav.on{background:var(--primary);color:#fff}\n.nav svg{width:18px;height:18px;flex:none}\n#side .sp{flex:1}\n#main{margin-left:240px;flex:1;min-width:0}\n#top{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:10px;padding:12px 22px;background:var(--bg);border-bottom:1px solid var(--line)}\n#top h1{font-size:18px;margin:0;flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n#gsearch{max-width:260px;width:100%}\n#content{padding:22px;max-width:1280px;margin:0 auto}\n#burger{display:none}\n@media(max-width:900px){\n #side{transform:translateX(-100%)}#side.open{transform:none;box-shadow:0 0 40px rgba(0,0,0,.4)}\n #main{margin-left:0}#burger{display:inline-flex}#content{padding:14px}#top{padding:10px 14px}#gsearch{display:none}\n}\n/* controls */\n.btn{border:0;border-radius:10px;padding:9px 16px;background:var(--primary);color:#fff;font-weight:600;cursor:pointer;transition:.15s}\n.btn:hover{background:var(--primary2)}.btn:disabled{opacity:.6;cursor:wait}\n.btn.ghost{background:transparent;border:1px solid var(--line);color:var(--text)}.btn.ghost:hover{background:var(--card)}\n.btn.danger{background:var(--failed)}.btn.sm{padding:5px 11px;font-size:13px;border-radius:8px}\ninput,select{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:9px 12px;outline:none;width:100%;min-width:0}\ninput:focus,select:focus{border-color:var(--primary);box-shadow:0 0 0 3px rgba(79,70,229,.18)}\nlabel{font-size:13px;color:var(--muted);display:block;margin-bottom:4px}\n.card{background:var(--card);border-radius:14px;padding:18px;box-shadow:var(--shadow);margin-bottom:16px;animation:fade .25s}\n@keyframes fade{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}\n.card h2{font-size:15px;margin:0 0 12px}\n.grid{display:grid;gap:14px}\n.stats{grid-template-columns:repeat(auto-fill,minmax(190px,1fr));margin-bottom:16px}\n.stat{background:var(--card);border-radius:14px;padding:16px;box-shadow:var(--shadow);animation:fade .3s}\n.stat .l{color:var(--muted);font-size:13px}.stat .n{font-size:26px;font-weight:700;line-height:1.2;margin-top:2px}\n.stat .d{font-size:12px;margin-top:2px}.up{color:var(--success)}.down{color:var(--failed)}.flat{color:var(--muted)}\n.two{grid-template-columns:repeat(auto-fit,minmax(340px,1fr))}\n@media(max-width:480px){.two{grid-template-columns:1fr}}\n.bar{display:flex;gap:10px;flex-wrap:wrap;align-items:end;margin-bottom:14px}.bar>div{flex:1;min-width:140px}.bar .fit{flex:none;min-width:0}\n.tw{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:14px}\nth{text-align:left;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em;padding:8px 10px;border-bottom:1px solid var(--line);white-space:nowrap}\ntd{padding:10px;border-bottom:1px solid var(--line);white-space:nowrap}tbody tr:hover{background:rgba(99,102,241,.06)}\n.clip{max-width:170px;overflow:hidden;text-overflow:ellipsis}\n.badge{display:inline-flex;align-items:center;gap:6px;padding:2px 10px;border-radius:99px;font-size:12px;font-weight:700;background:rgba(100,116,139,.15);color:var(--pending)}\n.badge:before{content:\"\";width:7px;height:7px;border-radius:50%;background:currentColor}\n.b-PENDING,.b-REGISTERED{color:var(--pending)}.b-UPLOADING{color:var(--uploading);background:rgba(14,165,233,.15)}\n.b-SUCCESS,.b-ACTIVE,.b-COMPLETE{color:var(--success);background:rgba(22,163,74,.15)}\n.b-FAILED,.b-BLOCKED{color:var(--failed);background:rgba(220,38,38,.15)}\n.b-UNKNOWN,.b-PARTIAL{color:var(--unknown);background:rgba(217,119,6,.15)}.b-INACTIVE{color:var(--muted)}\n.pager{display:flex;align-items:center;gap:10px;justify-content:flex-end;margin-top:12px;color:var(--muted);font-size:13px}\n.state{text-align:center;color:var(--muted);padding:38px 10px}.state.err{color:var(--failed)}\n.spin{width:26px;height:26px;border:3px solid var(--line);border-top-color:var(--primary);border-radius:50%;animation:sp .8s linear infinite;margin:0 auto 8px}\n@keyframes sp{to{transform:rotate(360deg)}}\n/* charts */\nsvg.ch{width:100%;height:auto;display:block}.ch text{fill:var(--muted);font-size:11px}.ch .gl{stroke:var(--line)}\n.c-success{fill:var(--success)}.c-failed{fill:var(--failed)}.c-primary{fill:var(--primary)}.c-PENDING{fill:var(--pending)}.c-UPLOADING{fill:var(--uploading)}.c-SUCCESS{fill:var(--success)}.c-FAILED{fill:var(--failed)}.c-UNKNOWN{fill:var(--unknown)}\n.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--muted);margin-top:8px}.legend i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:5px}\n/* modal / toast / login */\n#modal{position:fixed;inset:0;background:rgba(2,6,23,.55);display:grid;place-items:center;z-index:50;padding:16px}\n#modal .box{background:var(--card);border-radius:16px;padding:22px;max-width:680px;width:100%;max-height:88vh;overflow:auto;animation:fade .2s}\n.kv{display:grid;grid-template-columns:150px 1fr;gap:8px 12px;font-size:14px}.kv b{color:var(--muted);font-weight:500}.kv span{word-break:break-all}\n.toast{position:fixed;bottom:22px;left:50%;transform:translateX(-50%);background:#0f172a;color:#fff;padding:10px 18px;border-radius:10px;opacity:0;pointer-events:none;transition:.25s;z-index:60}.toast.show{opacity:1}\n#login{min-height:100vh;display:grid;place-items:center;padding:16px}#login .card{max-width:440px;width:100%}\n.err{color:var(--failed);font-size:14px;min-height:20px;margin-top:8px}\n.chip{display:inline-block;background:var(--bg);border-radius:8px;padding:4px 9px;margin:3px 4px 3px 0;cursor:pointer}\n.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}\n</style>\n</head>\n<body data-v=\"{{NONCE}}\">\n<div id=\"login\" class=\"hidden\">\n  <div class=\"card\">\n    <h1 style=\"margin:0 0 14px;font-size:22px\" data-i=\"loginTitle\">Activation Admin</h1>\n    <label for=\"secret\" data-i=\"adminSecret\">Admin Secret</label>\n    <input id=\"secret\" type=\"password\" autocomplete=\"current-password\">\n    <div class=\"row\" style=\"margin-top:14px\"><button id=\"loginBtn\" class=\"btn\" data-i=\"login\">Login</button>\n      <button id=\"lgLang\" class=\"btn ghost sm\">EN</button><button id=\"lgTheme\" class=\"btn ghost sm\" aria-label=\"theme\"><svg viewBox=\"0 0 24 24\" width=\"16\" height=\"16\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"9\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"/><path d=\"M12 3a9 9 0 0 0 0 18z\" fill=\"currentColor\"/></svg></button></div>\n    <div id=\"loginErr\" class=\"err\"></div>\n  </div>\n</div>\n\n<div id=\"app\" class=\"hidden\">\n  <aside id=\"side\">\n    <div class=\"brand\"><div class=\"logo\">S</div>Syncora</div>\n    <nav id=\"nav\"></nav><div class=\"sp\"></div>\n    <button class=\"nav\" id=\"logout\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9\"/></svg><span data-i=\"logout\">Logout</span></button>\n  </aside>\n  <div id=\"main\">\n    <header id=\"top\">\n      <button id=\"burger\" class=\"btn ghost sm\">☰</button>\n      <h1 id=\"title\"></h1>\n      <input id=\"gsearch\" type=\"search\">\n      <button id=\"refresh\" class=\"btn ghost sm\" data-i=\"refresh\">Refresh</button>\n      <button id=\"lang\" class=\"btn ghost sm\">EN</button>\n      <button id=\"theme\" class=\"btn ghost sm\" aria-label=\"theme\"><svg viewBox=\"0 0 24 24\" width=\"16\" height=\"16\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"9\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"/><path d=\"M12 3a9 9 0 0 0 0 18z\" fill=\"currentColor\"/></svg></button>\n    </header>\n    <main id=\"content\"></main>\n  </div>\n</div>\n<div id=\"modal\" class=\"hidden\"></div><div id=\"toast\" class=\"toast\"></div>\n\n<script nonce=\"{{NONCE}}\">\n\"use strict\";\nconst $=id=>document.getElementById(id);\n/* ---------------- i18n ---------------- */\nconst T={bn:{loginTitle:\"অ্যাক্টিভেশন অ্যাডমিন\",adminSecret:\"অ্যাডমিন সিক্রেট\",login:\"লগইন\",logout:\"লগআউট\",refresh:\"রিফ্রেশ\",wrong:\"সিক্রেট ভুল\",\noverview:\"ওভারভিউ\",chunks:\"চাঙ্ক\",files:\"ফাইল\",devices:\"ডিভাইস\",codes:\"অ্যাক্টিভেশন কোড\",logs:\"লগ\",health:\"সিস্টেম হেলথ\",\nsearch:\"সবকিছু খুঁজুন…\",loading:\"লোড হচ্ছে…\",empty:\"কোনো তথ্য নেই\",error:\"ত্রুটি\",retry:\"আবার চেষ্টা\",\ntotalDevices:\"মোট ডিভাইস\",activeDevices:\"সক্রিয় ডিভাইস\",totalFiles:\"মোট ফাইল\",totalChunks:\"মোট চাঙ্ক\",okChunks:\"সফল চাঙ্ক\",uploadingChunks:\"আপলোডিং চাঙ্ক\",\nfailedChunks:\"ব্যর্থ চাঙ্ক\",unknownChunks:\"UNKNOWN চাঙ্ক\",pendingChunks:\"পেন্ডিং চাঙ্ক\",storage:\"মোট চাঙ্ক সাইজ\",today:\"আজকের আপলোড\",last7:\"গত ৭ দিনের আপলোড\",\nvsY:\"গতকালের তুলনায়\",vsP:\"আগের ৭ দিনের তুলনায়\",d7:\"গত ৭ দিন\",d30:\"গত ৩০ দিন\",custom:\"কাস্টম\",from:\"শুরু\",to:\"শেষ\",device:\"ডিভাইস\",allDev:\"সব ডিভাইস\",\ncDaily:\"দৈনিক চাঙ্ক আপলোড\",cSF:\"সফল বনাম ব্যর্থ\",cDev:\"ডিভাইস অনুযায়ী আপলোড\",cDist:\"স্ট্যাটাস বণ্টন\",cSize:\"দৈনিক আপলোড সাইজ\",\nfailedNote:\"ব্যর্থ = বর্তমানে FAILED অবস্থায় থাকা চাঙ্ক\",\nstatus:\"স্ট্যাটাস\",allStatus:\"সব স্ট্যাটাস\",fileId:\"ফাইল আইডি\",hash:\"চাঙ্ক হ্যাশ\",idx:\"ইনডেক্স\",total:\"মোট চাঙ্ক\",size:\"সাইজ\",tref:\"টেলিগ্রাম রেফারেন্স\",created:\"তৈরি\",updated:\"আপডেট\",\ncopyHash:\"হ্যাশ কপি\",copyRef:\"রেফ কপি\",copied:\"কপি হয়েছে\",details:\"বিস্তারিত\",prev:\"আগের\",next:\"পরের\",page:\"পেজ\",rows:\"টি\",close:\"বন্ধ\",\nexportCsv:\"CSV এক্সপোর্ট\",exportJson:\"JSON এক্সপোর্ট\",markFailed:\"FAILED করুন (রিট্রাই অনুমোদন)\",confirm:\"নিশ্চিত করুন\",cancel:\"বাতিল\",sure:\"আপনি কি নিশ্চিত?\",\nfileName:\"ফাইলের নাম\",mime:\"MIME\",sha:\"SHA-256\",manifest:\"ম্যানিফেস্ট\",vault:\"ভল্ট কপি মোছা যাবে\",yes:\"হ্যাঁ\",no:\"না\",ok:\"সফল\",\ndevName:\"ডিভাইসের নাম\",lastSeen:\"শেষ দেখা\",firstSeen:\"প্রথম দেখা\",block:\"ব্লক\",unblock:\"আনব্লক\",viewChunks:\"চাঙ্ক দেখুন\",viewFiles:\"ফাইল দেখুন\",blockQ:\"এই ডিভাইস ব্লক করবেন?\",\ngen:\"কোড তৈরি\",count:\"কতগুলো\",days:\"মেয়াদ (দিন)\",lifetime:\"আজীবন\",revoke:\"রিভোক\",revokeQ:\"এই কোড বাতিল করবেন?\",code:\"কোড\",expires:\"মেয়াদ\",activated:\"অ্যাক্টিভ হয়েছে\",\nunused:\"অব্যবহৃত\",revoked:\"বাতিল\",expired:\"মেয়াদোত্তীর্ণ\",copyAll:\"সব কপি\",\nlAdmin:\"অ্যাডমিন লগ\",lApi:\"API অ্যাক্টিভিটি\",lErr:\"এরর লগ\",action:\"অ্যাকশন\",time:\"সময়\",ip:\"IP\",detail:\"বিবরণ\",path:\"পাথ\",code2:\"কোড\",ms:\"ms\",\nhWorker:\"ওয়ার্কার\",hDb:\"D1 ডাটাবেস\",hApi:\"API (২৪ ঘণ্টা)\",hLast:\"শেষ সফল রিকোয়েস্ট\",hErrs:\"সাম্প্রতিক API এরর\",hDbErr:\"ডাটাবেস কোয়েরি এরর\",hCfg:\"কনফিগারেশন\",hMissing:\"অনুপস্থিত টেবিল\",hLat:\"ল্যাটেন্সি\",never:\"কখনো না\",updatedAt:\"আপডেট\",\ntokenOk:\"TOKEN_SECRET ঠিক আছে\",adminOk:\"ADMIN_SECRET সেট আছে\",license:\"লাইসেন্স চেক\",\ncntOk:\"সফল\",cntFail:\"ব্যর্থ\",cntUnk:\"UNKNOWN\",cntPend:\"পেন্ডিং\",cntUpl:\"আপলোডিং\",cntMiss:\"ম্যানিফেস্টে নেই\",\nnoteUnknown:\"UNKNOWN কখনো নিজে থেকে SUCCESS হয় না।\"},\nen:{loginTitle:\"Activation Admin\",adminSecret:\"Admin Secret\",login:\"Login\",logout:\"Logout\",refresh:\"Refresh\",wrong:\"Wrong secret\",\noverview:\"Overview\",chunks:\"Chunks\",files:\"Files\",devices:\"Devices\",codes:\"Activation codes\",logs:\"Logs\",health:\"System health\",\nsearch:\"Search everything…\",loading:\"Loading…\",empty:\"No data\",error:\"Error\",retry:\"Retry\",\ntotalDevices:\"Total devices\",activeDevices:\"Active devices\",totalFiles:\"Total files\",totalChunks:\"Total chunks\",okChunks:\"Successful chunks\",uploadingChunks:\"Uploading chunks\",\nfailedChunks:\"Failed chunks\",unknownChunks:\"Unknown chunks\",pendingChunks:\"Pending chunks\",storage:\"Chunk storage size\",today:\"Uploads today\",last7:\"Uploads last 7 days\",\nvsY:\"vs yesterday\",vsP:\"vs previous 7 days\",d7:\"Last 7 days\",d30:\"Last 30 days\",custom:\"Custom\",from:\"From\",to:\"To\",device:\"Device\",allDev:\"All devices\",\ncDaily:\"Daily chunk uploads\",cSF:\"Successful vs failed\",cDev:\"Uploads by device\",cDist:\"Status distribution\",cSize:\"Daily upload size\",\nfailedNote:\"Failed = chunks currently in FAILED state\",\nstatus:\"Status\",allStatus:\"All statuses\",fileId:\"File ID\",hash:\"Chunk hash\",idx:\"Index\",total:\"Total chunks\",size:\"Size\",tref:\"Telegram reference\",created:\"Created\",updated:\"Updated\",\ncopyHash:\"Copy hash\",copyRef:\"Copy ref\",copied:\"Copied\",details:\"Details\",prev:\"Prev\",next:\"Next\",page:\"Page\",rows:\"rows\",close:\"Close\",\nexportCsv:\"Export CSV\",exportJson:\"Export JSON\",markFailed:\"Mark FAILED (allow retry)\",confirm:\"Confirm\",cancel:\"Cancel\",sure:\"Are you sure?\",\nfileName:\"File name\",mime:\"MIME\",sha:\"SHA-256\",manifest:\"Manifest\",vault:\"Vault copy deletable\",yes:\"Yes\",no:\"No\",ok:\"OK\",\ndevName:\"Device name\",lastSeen:\"Last seen\",firstSeen:\"First seen\",block:\"Block\",unblock:\"Unblock\",viewChunks:\"View chunks\",viewFiles:\"View files\",blockQ:\"Block this device?\",\ngen:\"Generate codes\",count:\"How many\",days:\"Validity (days)\",lifetime:\"Lifetime\",revoke:\"Revoke\",revokeQ:\"Revoke this code?\",code:\"Code\",expires:\"Expires\",activated:\"Activated\",\nunused:\"Unused\",revoked:\"Revoked\",expired:\"Expired\",copyAll:\"Copy all\",\nlAdmin:\"Admin log\",lApi:\"API activity\",lErr:\"Error log\",action:\"Action\",time:\"Time\",ip:\"IP\",detail:\"Detail\",path:\"Path\",code2:\"Code\",ms:\"ms\",\nhWorker:\"Worker\",hDb:\"D1 database\",hApi:\"API (24h)\",hLast:\"Last successful request\",hErrs:\"Recent API errors\",hDbErr:\"Database query errors\",hCfg:\"Configuration\",hMissing:\"Missing tables\",hLat:\"Latency\",never:\"never\",updatedAt:\"Updated\",\ntokenOk:\"TOKEN_SECRET OK\",adminOk:\"ADMIN_SECRET set\",license:\"License check\",\ncntOk:\"Success\",cntFail:\"Failed\",cntUnk:\"Unknown\",cntPend:\"Pending\",cntUpl:\"Uploading\",cntMiss:\"Not in manifest\",\nnoteUnknown:\"UNKNOWN is never promoted to SUCCESS automatically.\"}};\nlet lang=localStorage.getItem(\"lang\")||\"bn\";\nconst t=k=>(T[lang][k]??T.en[k]??k);\n/* ---------------- helpers ---------------- */\nconst esc=s=>String(s==null?\"\":s).replace(/[&<>\"']/g,c=>({\"&\":\"&amp;\",\"<\":\"&lt;\",\">\":\"&gt;\",'\"':\"&quot;\",\"'\":\"&#39;\"}[c]));\nconst loc=lang=>lang===\"bn\"?\"bn-BD\":\"en-GB\";\nconst num=n=>Number(n||0).toLocaleString(loc(lang));\nconst fdt=ms=>ms?new Date(Number(ms)).toLocaleString(loc(lang),{dateStyle:\"medium\",timeStyle:\"short\"}):\"-\";\nconst fsz=b=>{b=Number(b||0);const u=[\"B\",\"KB\",\"MB\",\"GB\",\"TB\"];let i=0;while(b>=1024&&i<4){b/=1024;i++}return b.toLocaleString(loc(lang),{maximumFractionDigits:i?1:0})+\" \"+u[i]};\nconst short=(s,n=12)=>{s=String(s||\"\");return s.length>n*2?s.slice(0,n)+\"…\"+s.slice(-6):s};\nconst badge=s=>'<span class=\"badge b-'+esc(s)+'\">'+esc(s)+\"</span>\";\nfunction toast(m){const e=$(\"toast\");e.textContent=m;e.classList.add(\"show\");setTimeout(()=>e.classList.remove(\"show\"),1700)}\nfunction copy(txt){(navigator.clipboard?navigator.clipboard.writeText(txt):Promise.reject()).then(()=>toast(t(\"copied\")),()=>toast(\"Copy failed\"))}\nconst dayStartMs=()=>{const d=new Date();d.setHours(0,0,0,0);return d.getTime()};\nconst tzMin=()=>-new Date().getTimezoneOffset();\nlet authed=false;\nasync function api(path,opt={}){\n  const o={method:opt.body?\"POST\":\"GET\",credentials:\"same-origin\",headers:{}};\n  if(opt.body){o.body=JSON.stringify(opt.body);o.headers[\"Content-Type\"]=\"application/json\";o.headers[\"X-Syncora-Admin\"]=\"1\"}\n  const r=await fetch(\"/admin/api/\"+path,o);let j={};try{j=await r.json()}catch(e){}\n  if(r.status===401&&path!==\"login\"){showLogin();throw new Error(\"auth\")}\n  if(!r.ok||j.success===false){const e=new Error(j.error||(\"HTTP \"+r.status));e.code=j.code;throw e}\n  return j;\n}\nconst qs=o=>Object.entries(o).filter(([,v])=>v!==\"\"&&v!=null).map(([k,v])=>encodeURIComponent(k)+\"=\"+encodeURIComponent(v)).join(\"&\");\nfunction confirmBox(msg){return new Promise(res=>{const m=$(\"modal\");m.classList.remove(\"hidden\");\n m.innerHTML='<div class=\"box\"><h2 style=\"margin-top:0\">'+esc(t(\"confirm\"))+'</h2><p>'+esc(msg)+'</p><div class=\"row\" style=\"justify-content:flex-end\"><button class=\"btn ghost\" id=\"cn\">'+esc(t(\"cancel\"))+'</button><button class=\"btn danger\" id=\"cy\">'+esc(t(\"confirm\"))+\"</button></div></div>\";\n $(\"cn\").onclick=()=>{closeModal();res(false)};$(\"cy\").onclick=()=>{closeModal();res(true)}})}\nfunction closeModal(){$(\"modal\").classList.add(\"hidden\");$(\"modal\").innerHTML=\"\"}\n$(\"modal\").addEventListener(\"click\",e=>{if(e.target===$(\"modal\"))closeModal()});\nfunction loading(el){el.innerHTML='<div class=\"state\"><div class=\"spin\"></div>'+esc(t(\"loading\"))+\"</div>\"}\nfunction errState(el,e,again){el.innerHTML='<div class=\"state err\">'+esc(t(\"error\"))+\": \"+esc(e.message)+'<br><button class=\"btn ghost sm\" id=\"rt\">'+esc(t(\"retry\"))+\"</button></div>\";const b=$(\"rt\");if(b)b.onclick=again}\n/* ---------------- charts (pure SVG) ---------------- */\nfunction emptyChart(){return'<div class=\"state\">'+esc(t(\"empty\"))+\"</div>\"}\nfunction barChart(labels,vals,cls,fmt){\n  if(!vals.some(v=>v>0))return emptyChart();\n  const W=640,H=200,pl=40,pb=24,pt=10,max=Math.max(...vals),n=vals.length,bw=(W-pl)/n;\n  let s='<svg class=\"ch\" viewBox=\"0 0 '+W+\" \"+(H+pb)+'\">';\n  for(let i=0;i<=3;i++){const y=pt+(H-pt)*i/3;s+='<line class=\"gl\" x1=\"'+pl+'\" x2=\"'+W+'\" y1=\"'+y+'\" y2=\"'+y+'\"/><text x=\"'+(pl-5)+'\" y=\"'+(y+4)+'\" text-anchor=\"end\">'+esc(fmt(max*(3-i)/3))+\"</text>\"}\n  vals.forEach((v,i)=>{const h=(H-pt)*v/max,x=pl+i*bw+bw*.15;s+='<rect class=\"'+cls+'\" rx=\"3\" x=\"'+x+'\" y=\"'+(H-h)+'\" width=\"'+bw*.7+'\" height=\"'+h+'\"><title>'+esc(labels[i]+\": \"+fmt(v))+\"</title></rect>\"});\n  const step=Math.ceil(n/8);labels.forEach((l,i)=>{if(i%step===0)s+='<text x=\"'+(pl+i*bw+bw/2)+'\" y=\"'+(H+16)+'\" text-anchor=\"middle\">'+esc(l.slice(5))+\"</text>\"});\n  return s+\"</svg>\"}\nfunction stackChart(labels,a,b){\n  const tot=a.map((v,i)=>v+b[i]);if(!tot.some(v=>v>0))return emptyChart();\n  const W=640,H=200,pl=40,pb=24,pt=10,max=Math.max(...tot),n=a.length,bw=(W-pl)/n;\n  let s='<svg class=\"ch\" viewBox=\"0 0 '+W+\" \"+(H+pb)+'\">';\n  for(let i=0;i<=3;i++){const y=pt+(H-pt)*i/3;s+='<line class=\"gl\" x1=\"'+pl+'\" x2=\"'+W+'\" y1=\"'+y+'\" y2=\"'+y+'\"/><text x=\"'+(pl-5)+'\" y=\"'+(y+4)+'\" text-anchor=\"end\">'+Math.round(max*(3-i)/3)+\"</text>\"}\n  a.forEach((v,i)=>{const ha=(H-pt)*v/max,hb=(H-pt)*b[i]/max,x=pl+i*bw+bw*.15;\n   s+='<rect class=\"c-success\" x=\"'+x+'\" y=\"'+(H-ha)+'\" width=\"'+bw*.7+'\" height=\"'+ha+'\"><title>'+esc(labels[i]+\" \"+t(\"cntOk\")+\": \"+v)+'</title></rect><rect class=\"c-failed\" x=\"'+x+'\" y=\"'+(H-ha-hb)+'\" width=\"'+bw*.7+'\" height=\"'+hb+'\"><title>'+esc(labels[i]+\" \"+t(\"cntFail\")+\": \"+b[i])+\"</title></rect>\"});\n  const step=Math.ceil(n/8);labels.forEach((l,i)=>{if(i%step===0)s+='<text x=\"'+(pl+i*bw+bw/2)+'\" y=\"'+(H+16)+'\" text-anchor=\"middle\">'+esc(l.slice(5))+\"</text>\"});\n  return s+'</svg><div class=\"legend\"><span><i class=\"c-success\" style=\"background:var(--success)\"></i>'+esc(t(\"cntOk\"))+'</span><span><i style=\"background:var(--failed)\"></i>'+esc(t(\"cntFail\"))+\"</span></div>\"}\nfunction donut(d){\n  const keys=Object.keys(d),sum=keys.reduce((a,k)=>a+d[k],0);if(!sum)return emptyChart();\n  const R=70,C=2*Math.PI*R;let off=0,s='<svg class=\"ch\" viewBox=\"0 0 200 180\" style=\"max-width:260px;margin:0 auto\"><g transform=\"rotate(-90 100 90)\">';\n  keys.forEach(k=>{const len=C*d[k]/sum;if(len>0){s+='<circle cx=\"100\" cy=\"90\" r=\"'+R+'\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"26\" stroke-dasharray=\"'+len+\" \"+(C-len)+'\" stroke-dashoffset=\"'+(-off)+'\" style=\"stroke:var(--'+k.toLowerCase()+')\"><title>'+esc(k+\": \"+d[k])+\"</title></circle>\";off+=len}});\n  s+='</g><text x=\"100\" y=\"95\" text-anchor=\"middle\" style=\"font-size:20px;font-weight:700;fill:var(--text)\">'+num(sum)+\"</text></svg><div class=\\\"legend\\\">\";\n  keys.forEach(k=>{s+='<span><i style=\"background:var(--'+k.toLowerCase()+')\"></i>'+esc(k)+\" \"+num(d[k])+\"</span>\"});return s+\"</div>\"}\nfunction hbars(rows){\n  if(!rows.length)return emptyChart();const max=Math.max(...rows.map(r=>r.total),1);\n  return rows.map(r=>{const name=r.device_name||short(r.device_id,8),w=n=>(100*n/max).toFixed(1)+\"%\";\n   return'<div style=\"margin:8px 0\"><div class=\"row\" style=\"justify-content:space-between;font-size:13px\"><span>'+esc(name)+'</span><span style=\"color:var(--muted)\">'+num(r.success)+\" / \"+num(r.failed)+\" / \"+num(r.total)+'</span></div><div style=\"display:flex;height:10px;border-radius:6px;overflow:hidden;background:var(--bg)\"><div style=\"width:'+w(r.success)+';background:var(--success)\"></div><div style=\"width:'+w(r.failed)+';background:var(--failed)\"></div><div style=\"width:'+w(r.total-r.success-r.failed)+';background:var(--pending);opacity:.5\"></div></div></div>'}).join(\"\")}\n/* ---------------- state / routing ---------------- */\nconst PAGES=[\"overview\",\"chunks\",\"files\",\"devices\",\"codes\",\"logs\",\"health\"];\nconst ICON={overview:\"M3 12l9-9 9 9M5 10v10h5v-6h4v6h5V10\",chunks:\"M21 16V8l-9-5-9 5v8l9 5 9-5zM3.3 7L12 12l8.7-5M12 22V12\",files:\"M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9l-6-6zM14 3v6h6\",devices:\"M7 2h10a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zM12 18h.01\",codes:\"M21 2l-2 2m-7.6 7.6a5.5 5.5 0 1 1-7.8 7.8 5.5 5.5 0 0 1 7.8-7.8zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4\",logs:\"M4 6h16M4 12h16M4 18h10\",health:\"M22 12h-4l-3 9L9 3l-3 9H2\"};\nlet page=\"overview\",view={chunks:{q:\"\",status:\"\",device_id:\"\",file_id:\"\",from:\"\",to:\"\",page:1},files:{q:\"\",device_id:\"\",status:\"\",page:1},devices:{q:\"\",status:\"\",page:1},logs:{kind:\"admin\",page:1},\n overview:{range:\"7\",from:\"\",to:\"\",device_id:\"\"}};\nfunction buildNav(){$(\"nav\").innerHTML=PAGES.map(p=>'<button class=\"nav'+(p===page?\" on\":\"\")+'\" data-p=\"'+p+'\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"'+ICON[p]+'\"/></svg><span>'+esc(t(p))+\"</span></button>\").join(\"\")}\nfunction applyI18n(){document.documentElement.lang=lang;document.querySelectorAll(\"[data-i]\").forEach(e=>e.textContent=t(e.dataset.i));\n $(\"gsearch\").placeholder=t(\"search\");$(\"lang\").textContent=$(\"lgLang\").textContent=lang===\"bn\"?\"EN\":\"বাং\";buildNav();$(\"title\").textContent=t(page)}\nfunction go(p){page=p;location.hash=p;$(\"side\").classList.remove(\"open\");buildNav();$(\"title\").textContent=t(p);render()}\n$(\"nav\").addEventListener(\"click\",e=>{const b=e.target.closest(\"[data-p]\");if(b)go(b.dataset.p)});\nwindow.addEventListener(\"hashchange\",()=>{const p=location.hash.slice(1);if(PAGES.includes(p)&&p!==page&&authed){page=p;buildNav();$(\"title\").textContent=t(p);render()}});\nfunction render(){const el=$(\"content\");({overview:pOverview,chunks:pChunks,files:pFiles,devices:pDevices,codes:pCodes,logs:pLogs,health:pHealth})[page](el)}\nfunction setTheme(th){document.documentElement.dataset.theme=th;localStorage.setItem(\"theme\",th)}\nfunction toggleTheme(){setTheme(document.documentElement.dataset.theme===\"dark\"?\"light\":\"dark\")}\nfunction toggleLang(){lang=lang===\"bn\"?\"en\":\"bn\";localStorage.setItem(\"lang\",lang);applyI18n();if(authed)render()}\n/* ---------------- auth ---------------- */\nfunction showLogin(){authed=false;$(\"app\").classList.add(\"hidden\");$(\"login\").classList.remove(\"hidden\");$(\"secret\").value=\"\";applyI18n()}\nfunction showApp(){authed=true;$(\"login\").classList.add(\"hidden\");$(\"app\").classList.remove(\"hidden\");const p=location.hash.slice(1);page=PAGES.includes(p)?p:\"overview\";applyI18n();render()}\nasync function doLogin(){const s=$(\"secret\").value;if(!s){$(\"loginErr\").textContent=t(\"wrong\");return}\n $(\"loginBtn\").disabled=true;try{await api(\"login\",{body:{secret:s}});$(\"secret\").value=\"\";$(\"loginErr\").textContent=\"\";showApp()}catch(e){$(\"loginErr\").textContent=e.code===\"RATE_LIMITED\"?e.message:t(\"wrong\")}$(\"loginBtn\").disabled=false}\n/* ---------------- generic table + pager ---------------- */\nfunction pager(total,pg,size,cb){const pages=Math.max(1,Math.ceil(total/size));\n return'<div class=\"pager\"><span>'+num(total)+\" \"+esc(t(\"rows\"))+\"</span><button class=\\\"btn ghost sm\\\" data-pg=\\\"-1\\\"\"+(pg<=1?\" disabled\":\"\")+\">\"+esc(t(\"prev\"))+\"</button><span>\"+esc(t(\"page\"))+\" \"+pg+\" / \"+pages+'</span><button class=\"btn ghost sm\" data-pg=\"1\"'+(pg>=pages?\" disabled\":\"\")+\">\"+esc(t(\"next\"))+\"</button></div>\"}\nfunction bindPager(el,v,reload){el.querySelectorAll(\"[data-pg]\").forEach(b=>b.onclick=()=>{v.page+=Number(b.dataset.pg);reload()})}\nfunction exportBtns(type,params){const u=f=>\"/admin/api/export?\"+qs({...params,type,format:f});\n return'<a class=\"btn ghost sm\" href=\"'+esc(u(\"csv\"))+'\" download>'+esc(t(\"exportCsv\"))+'</a> <a class=\"btn ghost sm\" href=\"'+esc(u(\"json\"))+'\" download>'+esc(t(\"exportJson\"))+\"</a>\"}\nconst STAT_OPTS=[\"PENDING\",\"UPLOADING\",\"SUCCESS\",\"FAILED\",\"UNKNOWN\"];\n/* ---------------- overview ---------------- */\nasync function pOverview(el){\n const v=view.overview;\n el.innerHTML='<div class=\"card\"><div class=\"bar\"><div class=\"fit\"><label>&nbsp;</label><select id=\"ovr\"><option value=\"7\">'+esc(t(\"d7\"))+'</option><option value=\"30\">'+esc(t(\"d30\"))+'</option><option value=\"custom\">'+esc(t(\"custom\"))+'</option></select></div>'+\n  '<div id=\"cust\" class=\"fit hidden\"><div class=\"row\"><div><label>'+esc(t(\"from\"))+'</label><input type=\"date\" id=\"ovf\"></div><div><label>'+esc(t(\"to\"))+'</label><input type=\"date\" id=\"ovt\"></div></div></div>'+\n  '<div><label>'+esc(t(\"device\"))+'</label><select id=\"ovd\"><option value=\"\">'+esc(t(\"allDev\"))+'</option></select></div></div></div><div id=\"ovb\"></div>';\n $(\"ovr\").value=v.range;$(\"ovf\").value=v.from;$(\"ovt\").value=v.to;$(\"cust\").classList.toggle(\"hidden\",v.range!==\"custom\");\n const body=$(\"ovb\");\n try{const dl=await api(\"devices?page_size=200\");const s=$(\"ovd\");dl.devices.forEach(d=>{const o=document.createElement(\"option\");o.value=d.device_id;o.textContent=d.device_name||short(d.device_id,10);s.appendChild(o)});s.value=v.device_id}catch(e){if(e.message===\"auth\")return}\n const reload=()=>{v.range=$(\"ovr\").value;v.from=$(\"ovf\").value;v.to=$(\"ovt\").value;v.device_id=$(\"ovd\").value;pOverview(el)};\n [\"ovr\",\"ovf\",\"ovt\",\"ovd\"].forEach(i=>$(i).onchange=reload);\n const run=async()=>{\n  loading(body);\n  const ds=dayStartMs(),D=864e5;let from=ds-6*D,to=ds+D;\n  if(v.range===\"30\")from=ds-29*D;\n  if(v.range===\"custom\"&&v.from&&v.to){const a=new Date(v.from+\"T00:00:00\"),b=new Date(v.to+\"T00:00:00\");from=a.getTime();to=b.getTime()+D}\n  try{const j=await api(\"overview?\"+qs({from,to,day_start:ds,tz:tzMin(),device_id:v.device_id}));const s=j.stats;\n   const chg=(cur,prev,lbl)=>{if(!prev&&!cur)return'<div class=\"d flat\">'+esc(lbl)+\": —</div>\";if(!prev)return'<div class=\"d up\">▲ '+esc(lbl)+\" (+\"+num(cur)+\")</div>\";const p=Math.round(100*(cur-prev)/prev);return'<div class=\"d '+(p>0?\"up\":p<0?\"down\":\"flat\")+'\">'+(p>0?\"▲\":p<0?\"▼\":\"■\")+\" \"+Math.abs(p)+\"% \"+esc(lbl)+\"</div>\"};\n   const cards=[[t(\"totalDevices\"),num(s.devices_total)],[t(\"activeDevices\"),num(s.devices_active)],[t(\"totalFiles\"),num(s.files_total)],[t(\"totalChunks\"),num(s.chunks_total)],[t(\"okChunks\"),num(s.chunks_success)],[t(\"uploadingChunks\"),num(s.chunks_uploading)],\n    [t(\"failedChunks\"),num(s.chunks_failed)],[t(\"unknownChunks\"),num(s.chunks_unknown)],[t(\"pendingChunks\"),num(s.chunks_pending)],[t(\"storage\"),fsz(s.stored_bytes)],\n    [t(\"today\"),num(s.uploads_today),chg(s.uploads_today,s.uploads_yesterday,t(\"vsY\"))],[t(\"last7\"),num(s.uploads_7d),chg(s.uploads_7d,s.uploads_prev_7d,t(\"vsP\"))]];\n   const labels=j.series.map(x=>x.date);\n   body.innerHTML='<div class=\"grid stats\">'+cards.map(c=>'<div class=\"stat\"><div class=\"l\">'+esc(c[0])+'</div><div class=\"n\">'+c[1]+\"</div>\"+(c[2]||\"\")+\"</div>\").join(\"\")+\"</div>\"+\n    '<div class=\"grid two\"><div class=\"card\"><h2>'+esc(t(\"cDaily\"))+\"</h2>\"+barChart(labels,j.series.map(x=>x.success),\"c-primary\",x=>num(Math.round(x)))+'</div><div class=\"card\"><h2>'+esc(t(\"cSF\"))+\"</h2>\"+stackChart(labels,j.series.map(x=>x.success),j.series.map(x=>x.failed))+'<div class=\"legend\">'+esc(t(\"failedNote\"))+\"</div></div>\"+\n    '<div class=\"card\"><h2>'+esc(t(\"cDev\"))+\"</h2>\"+hbars(j.per_device)+'</div><div class=\"card\"><h2>'+esc(t(\"cDist\"))+\"</h2>\"+donut(j.distribution)+'</div><div class=\"card\"><h2>'+esc(t(\"cSize\"))+\"</h2>\"+barChart(labels,j.series.map(x=>x.bytes),\"c-success\",fsz)+\"</div></div>\"\n  }catch(e){if(e.message!==\"auth\")errState(body,e,run)}};\n run()}\n/* ---------------- chunks ---------------- */\nasync function pChunks(el){\n const v=view.chunks;\n el.innerHTML='<div class=\"card\"><div class=\"bar\"><div><label>'+esc(t(\"search\"))+'</label><input id=\"fq\" value=\"'+esc(v.q)+'\"></div><div class=\"fit\"><label>'+esc(t(\"status\"))+'</label><select id=\"fs\"><option value=\"\">'+esc(t(\"allStatus\"))+\"</option>\"+STAT_OPTS.map(s=>'<option'+(v.status===s?\" selected\":\"\")+\">\"+s+\"</option>\").join(\"\")+'</select></div>'+\n  '<div><label>'+esc(t(\"device\"))+'</label><input id=\"fd\" value=\"'+esc(v.device_id)+'\"></div><div><label>'+esc(t(\"fileId\"))+'</label><input id=\"ff\" value=\"'+esc(v.file_id)+'\"></div><div class=\"fit\"><label>'+esc(t(\"from\"))+'</label><input type=\"date\" id=\"fa\" value=\"'+esc(v.from)+'\"></div><div class=\"fit\"><label>'+esc(t(\"to\"))+'</label><input type=\"date\" id=\"fb\" value=\"'+esc(v.to)+'\"></div></div>'+\n  '<div class=\"row\" id=\"xp\"></div><div id=\"tb\" style=\"margin-top:12px\"></div></div>';\n const apply=()=>{v.q=$(\"fq\").value.trim();v.status=$(\"fs\").value;v.device_id=$(\"fd\").value.trim();v.file_id=$(\"ff\").value.trim();v.from=$(\"fa\").value;v.to=$(\"fb\").value;v.page=1;load()};\n [\"fq\",\"fd\",\"ff\"].forEach(i=>$(i).addEventListener(\"keydown\",e=>{if(e.key===\"Enter\")apply()}));[\"fs\",\"fa\",\"fb\"].forEach(i=>$(i).onchange=apply);\n const params=()=>({q:v.q,status:v.status,device_id:v.device_id,file_id:v.file_id,from:v.from?new Date(v.from+\"T00:00:00\").getTime():\"\",to:v.to?new Date(v.to+\"T00:00:00\").getTime()+864e5:\"\"});\n async function load(){const box=$(\"tb\");loading(box);$(\"xp\").innerHTML=exportBtns(\"chunks\",params());\n  try{const j=await api(\"chunks?\"+qs({...params(),page:v.page,page_size:25}));\n   if(!j.chunks.length){box.innerHTML='<div class=\"state\">'+esc(t(\"empty\"))+\"</div>\";return}\n   box.innerHTML='<div class=\"tw\"><table><thead><tr><th>'+[\"device\",\"fileId\",\"hash\",\"idx\",\"total\",\"size\",\"status\",\"tref\",\"created\",\"updated\",\"\"].map(k=>esc(t(k))).join(\"</th><th>\")+\"</th></tr></thead><tbody>\"+\n    j.chunks.map((c,i)=>'<tr><td class=\"mono clip\" title=\"'+esc(c.device_id)+'\">'+esc(short(c.device_id,8))+'</td><td class=\"mono clip\">'+esc(c.file_id||\"-\")+'</td><td class=\"mono\">'+esc(short(c.chunk_hash,6))+\"</td><td>\"+(c.chunk_index??\"-\")+\"</td><td>\"+(c.total_chunks??\"-\")+\"</td><td>\"+fsz(c.size_bytes)+\"</td><td>\"+badge(c.status)+'</td><td class=\"mono clip\">'+esc(short(c.telegram_ref||\"-\",8))+\"</td><td>\"+fdt(c.created_at)+\"</td><td>\"+fdt(c.updated_at)+'</td><td><button class=\"btn ghost sm\" data-d=\"'+i+'\">'+esc(t(\"details\"))+\"</button></td></tr>\").join(\"\")+\"</tbody></table></div>\"+pager(j.total,v.page,25);\n   bindPager(box,v,load);box.querySelectorAll(\"[data-d]\").forEach(b=>b.onclick=()=>chunkModal(j.chunks[b.dataset.d],load))\n  }catch(e){if(e.message!==\"auth\")errState(box,e,load)}}\n load()}\nasync function chunkModal(c,reload){\n const m=$(\"modal\");m.classList.remove(\"hidden\");\n const rows=[[\"device\",c.device_id],[\"devName\",c.device_name||\"-\"],[\"fileId\",c.file_id||\"-\"],[\"hash\",c.chunk_hash],[\"idx\",c.chunk_index],[\"total\",c.total_chunks],[\"size\",fsz(c.size_bytes)+\" (\"+c.size_bytes+\" B)\"],[\"tref\",c.telegram_ref||\"-\"],[\"Message ID\",c.telegram_message_id??\"-\"],[\"Attempts\",c.attempts],[\"Last error\",c.last_error||\"-\"],[\"Lease until\",c.lease_expires_at?fdt(c.lease_expires_at):\"-\"],[\"Uploaded\",fdt(c.uploaded_at)],[\"created\",fdt(c.created_at)],[\"updated\",fdt(c.updated_at)]];\n m.innerHTML='<div class=\"box\"><div class=\"row\" style=\"justify-content:space-between\"><h2 style=\"margin:0\">'+esc(t(\"details\"))+\" \"+badge(c.status)+'</h2><button class=\"btn ghost sm\" id=\"mc\">'+esc(t(\"close\"))+'</button></div><div class=\"kv\" style=\"margin-top:14px\">'+rows.map(r=>\"<b>\"+esc(T.en[r[0]]&&t(r[0])||r[0])+\"</b><span class=\\\"mono\\\">\"+esc(r[1])+\"</span>\").join(\"\")+'</div><div id=\"mf\"></div><div class=\"row\" style=\"margin-top:16px\"><button class=\"btn ghost sm\" id=\"ch\">'+esc(t(\"copyHash\"))+'</button><button class=\"btn ghost sm\" id=\"cr\"'+(c.telegram_ref?\"\":\" disabled\")+\">\"+esc(t(\"copyRef\"))+\"</button>\"+(c.status===\"UNKNOWN\"?'<button class=\"btn danger sm\" id=\"mk\">'+esc(t(\"markFailed\"))+\"</button>\":\"\")+\"</div>\"+(c.status===\"UNKNOWN\"?'<p style=\"color:var(--muted);font-size:13px\">'+esc(t(\"noteUnknown\"))+\"</p>\":\"\")+\"</div>\";\n $(\"mc\").onclick=closeModal;$(\"ch\").onclick=()=>copy(c.chunk_hash);$(\"cr\").onclick=()=>copy(c.telegram_ref);\n try{const j=await api(\"chunk?\"+qs({device_id:c.device_id,chunk_hash:c.chunk_hash}));if(j.files.length&&$(\"mf\"))$(\"mf\").innerHTML='<h3 style=\"font-size:14px\">'+esc(t(\"files\"))+\"</h3>\"+j.files.map(f=>'<div class=\"mono\">'+esc(f.file_name)+\" — #\"+f.chunk_index+\" @ \"+f.chunk_offset+\"+\"+f.chunk_length+\"</div>\").join(\"\")}catch(e){}\n const mk=$(\"mk\");if(mk)mk.onclick=async()=>{if(!await confirmBox(t(\"sure\")))return;try{await api(\"chunk/mark-failed\",{body:{device_id:c.device_id,chunk_hash:c.chunk_hash}});toast(t(\"ok\"));reload()}catch(e){toast(e.message)}}}\n/* ---------------- files ---------------- */\nasync function pFiles(el){\n const v=view.files;\n el.innerHTML='<div class=\"card\"><div class=\"bar\"><div><label>'+esc(t(\"search\"))+'</label><input id=\"fq\" value=\"'+esc(v.q)+'\"></div><div><label>'+esc(t(\"device\"))+'</label><input id=\"fd\" value=\"'+esc(v.device_id)+'\"></div><div class=\"fit\"><label>'+esc(t(\"status\"))+'</label><select id=\"fs\"><option value=\"\">'+esc(t(\"allStatus\"))+\"</option>\"+[\"REGISTERED\",\"PENDING\",\"UPLOADING\",\"PARTIAL\",\"COMPLETE\",\"FAILED\",\"UNKNOWN\"].map(s=>\"<option\"+(v.status===s?\" selected\":\"\")+\">\"+s+\"</option>\").join(\"\")+'</select></div></div><div class=\"row\" id=\"xp\"></div><div id=\"tb\" style=\"margin-top:12px\"></div></div>';\n const apply=()=>{v.q=$(\"fq\").value.trim();v.device_id=$(\"fd\").value.trim();v.status=$(\"fs\").value;v.page=1;load()};\n [\"fq\",\"fd\"].forEach(i=>$(i).addEventListener(\"keydown\",e=>{if(e.key===\"Enter\")apply()}));$(\"fs\").onchange=apply;\n async function load(){const box=$(\"tb\");loading(box);$(\"xp\").innerHTML=exportBtns(\"files\",{q:v.q,device_id:v.device_id});\n  try{const j=await api(\"files?\"+qs({q:v.q,device_id:v.device_id,status:v.status,page:v.page,page_size:25}));\n   if(!j.files.length){box.innerHTML='<div class=\"state\">'+esc(t(\"empty\"))+\"</div>\";return}\n   box.innerHTML='<div class=\"tw\"><table><thead><tr><th>'+[\"fileName\",\"device\",\"size\",\"status\",\"chunks\",\"vault\",\"created\",\"\"].map(k=>esc(t(k))).join(\"</th><th>\")+\"</th></tr></thead><tbody>\"+\n    j.files.map((f,i)=>'<tr><td>'+esc(f.file_name)+'</td><td class=\"mono clip\">'+esc(short(f.device_id,8))+\"</td><td>\"+fsz(f.size_bytes)+\"</td><td>\"+badge(f.status)+\"</td><td>\"+f.counts.success+\" / \"+f.total_chunks+\"</td><td>\"+esc(f.can_delete_vault_copy?t(\"yes\"):t(\"no\"))+\"</td><td>\"+fdt(f.created_at)+'</td><td><button class=\"btn ghost sm\" data-d=\"'+i+'\">'+esc(t(\"details\"))+\"</button></td></tr>\").join(\"\")+\"</tbody></table></div>\"+pager(j.total,v.page,25);\n   bindPager(box,v,load);box.querySelectorAll(\"[data-d]\").forEach(b=>b.onclick=()=>fileModal(j.files[b.dataset.d]))\n  }catch(e){if(e.message!==\"auth\")errState(box,e,load)}}\n load()}\nasync function fileModal(f){\n const m=$(\"modal\");m.classList.remove(\"hidden\");loading(m.appendChild(document.createElement(\"div\")));\n try{const j=await api(\"file?\"+qs({device_id:f.device_id,file_id:f.file_id}));const F=j.file,c=F.counts;\n  const rows=[[\"fileName\",F.file_name],[\"fileId\",F.file_id],[\"device\",F.device_id],[\"size\",fsz(F.size_bytes)],[\"mime\",F.mime_type||\"-\"],[\"sha\",F.sha256],[\"total\",F.total_chunks],[\"manifest\",F.manifest_complete?t(\"yes\"):t(\"no\")],[\"vault\",F.can_delete_vault_copy?t(\"yes\"):t(\"no\")],[\"created\",fdt(F.created_at)],[\"updated\",fdt(F.updated_at)]];\n  m.innerHTML='<div class=\"box\"><div class=\"row\" style=\"justify-content:space-between\"><h2 style=\"margin:0\">'+esc(F.file_name)+\" \"+badge(F.status)+'</h2><button class=\"btn ghost sm\" id=\"mc\">'+esc(t(\"close\"))+'</button></div><div class=\"kv\" style=\"margin:14px 0\">'+rows.map(r=>\"<b>\"+esc(t(r[0]))+'</b><span class=\"mono\">'+esc(r[1])+\"</span>\").join(\"\")+\"</div>\"+\n   '<div class=\"row\" style=\"margin-bottom:10px\">'+[[\"cntOk\",c.success,\"SUCCESS\"],[\"cntUpl\",c.uploading,\"UPLOADING\"],[\"cntPend\",c.pending,\"PENDING\"],[\"cntFail\",c.failed,\"FAILED\"],[\"cntUnk\",c.unknown,\"UNKNOWN\"]].map(x=>badge(x[2]).replace(esc(x[2]),esc(t(x[0]))+\" \"+x[1])).join(\" \")+(c.missing_from_manifest?\" <span class=\\\"badge\\\">\"+esc(t(\"cntMiss\"))+\" \"+c.missing_from_manifest+\"</span>\":\"\")+\"</div>\"+\n   (j.chunks.length?'<div class=\"tw\"><table><thead><tr><th>#</th><th>'+esc(t(\"hash\"))+\"</th><th>Offset</th><th>\"+esc(t(\"size\"))+\"</th><th>\"+esc(t(\"status\"))+\"</th></tr></thead><tbody>\"+j.chunks.map(x=>'<tr><td>'+x.chunk_index+'</td><td class=\"mono\">'+esc(short(x.chunk_hash,6))+\"</td><td>\"+x.chunk_offset+\"</td><td>\"+fsz(x.chunk_length)+\"</td><td>\"+badge(x.status)+\"</td></tr>\").join(\"\")+\"</tbody></table></div>\":'<div class=\"state\">'+esc(t(\"empty\"))+\"</div>\")+\"</div>\";\n  $(\"mc\").onclick=closeModal}catch(e){m.innerHTML='<div class=\"box state err\">'+esc(e.message)+'<br><button class=\"btn ghost sm\" id=\"mc\">'+esc(t(\"close\"))+\"</button></div>\";$(\"mc\").onclick=closeModal}}\n/* ---------------- devices ---------------- */\nasync function pDevices(el){\n const v=view.devices;\n el.innerHTML='<div class=\"card\"><div class=\"bar\"><div><label>'+esc(t(\"search\"))+'</label><input id=\"fq\" value=\"'+esc(v.q)+'\"></div><div class=\"fit\"><label>'+esc(t(\"status\"))+'</label><select id=\"fs\"><option value=\"\">'+esc(t(\"allStatus\"))+\"</option>\"+[\"ACTIVE\",\"INACTIVE\",\"BLOCKED\"].map(s=>\"<option\"+(v.status===s?\" selected\":\"\")+\">\"+s+\"</option>\").join(\"\")+'</select></div></div><div class=\"row\" id=\"xp\"></div><div id=\"tb\" style=\"margin-top:12px\"></div></div>';\n $(\"fq\").addEventListener(\"keydown\",e=>{if(e.key===\"Enter\"){v.q=$(\"fq\").value.trim();v.page=1;load()}});$(\"fs\").onchange=()=>{v.status=$(\"fs\").value;v.page=1;load()};\n async function load(){const box=$(\"tb\");loading(box);$(\"xp\").innerHTML=exportBtns(\"devices\",{q:v.q,status:v.status});\n  try{const j=await api(\"devices?\"+qs({q:v.q,status:v.status,page:v.page,page_size:25}));\n   if(!j.devices.length){box.innerHTML='<div class=\"state\">'+esc(t(\"empty\"))+\"</div>\";return}\n   box.innerHTML='<div class=\"tw\"><table><thead><tr><th>'+[\"device\",\"devName\",\"lastSeen\",\"firstSeen\",\"files\",\"chunks\",\"okChunks\",\"failedChunks\",\"status\",\"\"].map(k=>esc(t(k))).join(\"</th><th>\")+\"</th></tr></thead><tbody>\"+\n    j.devices.map((d,i)=>'<tr><td class=\"mono clip\" title=\"'+esc(d.device_id)+'\">'+esc(short(d.device_id,8))+\"</td><td>\"+esc(d.device_name||\"-\")+\"</td><td>\"+fdt(d.last_seen_at)+\"</td><td>\"+fdt(d.first_seen_at)+\"</td><td>\"+d.files+\"</td><td>\"+d.chunks+\"</td><td>\"+d.success+\"</td><td>\"+d.failed+\"</td><td>\"+badge(d.status)+'</td><td class=\"row\"><button class=\"btn ghost sm\" data-c=\"'+i+'\">'+esc(t(\"viewChunks\"))+'</button><button class=\"btn ghost sm\" data-f=\"'+i+'\">'+esc(t(\"viewFiles\"))+'</button><button class=\"btn '+(d.is_blocked?\"ghost\":\"danger\")+' sm\" data-b=\"'+i+'\">'+esc(d.is_blocked?t(\"unblock\"):t(\"block\"))+\"</button></td></tr>\").join(\"\")+\"</tbody></table></div>\"+pager(j.total,v.page,25);\n   bindPager(box,v,load);\n   box.querySelectorAll(\"[data-c]\").forEach(b=>b.onclick=()=>{view.chunks.device_id=j.devices[b.dataset.c].device_id;view.chunks.page=1;go(\"chunks\")});\n   box.querySelectorAll(\"[data-f]\").forEach(b=>b.onclick=()=>{view.files.device_id=j.devices[b.dataset.f].device_id;view.files.page=1;go(\"files\")});\n   box.querySelectorAll(\"[data-b]\").forEach(b=>b.onclick=async()=>{const d=j.devices[b.dataset.b];if(!d.is_blocked&&!await confirmBox(t(\"blockQ\")+\" \"+short(d.device_id,10)))return;\n    try{await api(d.is_blocked?\"device/unblock\":\"device/block\",{body:{device_id:d.device_id}});toast(t(\"ok\"));load()}catch(e){toast(e.message)}})\n  }catch(e){if(e.message!==\"auth\")errState(box,e,load)}}\n load()}\n/* ---------------- activation codes ---------------- */\nasync function pCodes(el){\n el.innerHTML='<div class=\"card\"><h2>'+esc(t(\"gen\"))+'</h2><div class=\"bar\"><div><label>'+esc(t(\"count\"))+'</label><input type=\"number\" id=\"gc\" min=\"1\" max=\"100\" value=\"1\"></div><div><label>'+esc(t(\"days\"))+'</label><input type=\"number\" id=\"gd\" min=\"1\" max=\"3650\" value=\"30\"></div><div class=\"fit\"><label><input type=\"checkbox\" id=\"gl\" style=\"width:auto\"> '+esc(t(\"lifetime\"))+'</label><button class=\"btn\" id=\"gb\">'+esc(t(\"gen\"))+'</button></div></div><div id=\"go\"></div></div><div class=\"card\"><div id=\"tb\"></div></div>';\n $(\"gl\").onchange=()=>$(\"gd\").disabled=$(\"gl\").checked;\n $(\"gb\").onclick=async()=>{$(\"gb\").disabled=true;try{const j=await api(\"generate\",{body:{count:+$(\"gc\").value||1,days:$(\"gl\").checked?null:(+$(\"gd\").value||30)}});\n  $(\"go\").innerHTML='<div class=\"row\" style=\"justify-content:space-between\"><b>'+j.codes.length+'</b><button class=\"btn ghost sm\" id=\"ca\">'+esc(t(\"copyAll\"))+\"</button></div>\"+j.codes.map(c=>'<span class=\"chip mono\" data-cp=\"'+esc(c)+'\">'+esc(c)+\"</span>\").join(\"\");\n  $(\"ca\").onclick=()=>copy(j.codes.join(\"\\n\"));$(\"go\").querySelectorAll(\"[data-cp]\").forEach(x=>x.onclick=()=>copy(x.dataset.cp));load()}catch(e){toast(e.message)}$(\"gb\").disabled=false};\n async function load(){const box=$(\"tb\");loading(box);\n  try{const j=await api(\"codes\");if(!j.codes.length){box.innerHTML='<div class=\"state\">'+esc(t(\"empty\"))+\"</div>\";return}\n   const st=c=>c.is_revoked?\"REVOKED\":(c.expires_at&&c.expires_at<=Date.now()?\"EXPIRED\":(c.device_id&&c.activated_at?\"ACTIVE\":\"UNUSED\"));\n   box.innerHTML='<div class=\"tw\"><table><thead><tr><th>'+[\"code\",\"status\",\"device\",\"activated\",\"expires\",\"\"].map(k=>esc(t(k))).join(\"</th><th>\")+\"</th></tr></thead><tbody>\"+\n    j.codes.map((c,i)=>{const s=st(c);return'<tr><td class=\"mono\" style=\"cursor:pointer\" data-cp=\"'+esc(c.code)+'\">'+esc(c.code)+\"</td><td>\"+badge(s===\"REVOKED\"?\"FAILED\":s===\"EXPIRED\"?\"UNKNOWN\":s===\"ACTIVE\"?\"ACTIVE\":\"PENDING\").replace(/>[A-Z]+<\\/span>$/,\">\"+s+\"</span>\")+'</td><td class=\"mono clip\">'+esc(short(c.device_id||\"-\",8))+\"</td><td>\"+fdt(c.activated_at)+\"</td><td>\"+(c.expires_at?fdt(c.expires_at):esc(t(\"lifetime\")))+\"</td><td>\"+(c.is_revoked?\"\":'<button class=\"btn danger sm\" data-r=\"'+i+'\">'+esc(t(\"revoke\"))+\"</button>\")+\"</td></tr>\"}).join(\"\")+\"</tbody></table></div>\";\n   box.querySelectorAll(\"[data-cp]\").forEach(x=>x.onclick=()=>copy(x.dataset.cp));\n   box.querySelectorAll(\"[data-r]\").forEach(b=>b.onclick=async()=>{const c=j.codes[b.dataset.r];if(!await confirmBox(t(\"revokeQ\")+\" \"+c.code))return;try{await api(\"revoke\",{body:{code:c.code}});toast(t(\"ok\"));load()}catch(e){toast(e.message)}})\n  }catch(e){if(e.message!==\"auth\")errState(box,e,load)}}\n load()}\n/* ---------------- logs ---------------- */\nasync function pLogs(el){\n const v=view.logs;\n el.innerHTML='<div class=\"card\"><div class=\"bar\"><div class=\"fit\"><label>&nbsp;</label><select id=\"lk\"><option value=\"admin\">'+esc(t(\"lAdmin\"))+'</option><option value=\"api\">'+esc(t(\"lApi\"))+'</option><option value=\"errors\">'+esc(t(\"lErr\"))+\"</option></select></div></div><div class=\\\"row\\\" id=\\\"xp\\\"></div><div id=\\\"tb\\\" style=\\\"margin-top:12px\\\"></div></div>\";\n $(\"lk\").value=v.kind;$(\"lk\").onchange=()=>{v.kind=$(\"lk\").value;v.page=1;load()};\n async function load(){const box=$(\"tb\");loading(box);$(\"xp\").innerHTML=v.kind===\"admin\"?exportBtns(\"admin_logs\",{}):exportBtns(\"api_logs\",{});\n  try{const j=await api(\"logs?\"+qs({kind:v.kind,page:v.page,page_size:50}));if(!j.logs.length){box.innerHTML='<div class=\"state\">'+esc(t(\"empty\"))+\"</div>\";return}\n   const head=v.kind===\"admin\"?[\"time\",\"action\",\"status\",\"ip\",\"detail\"]:[\"time\",\"path\",\"device\",\"status\",\"code2\",\"ms\",\"detail\"];\n   box.innerHTML='<div class=\"tw\"><table><thead><tr><th>'+head.map(k=>esc(t(k))).join(\"</th><th>\")+\"</th></tr></thead><tbody>\"+j.logs.map(l=>v.kind===\"admin\"?\n    \"<tr><td>\"+fdt(l.created_at)+\"</td><td>\"+esc(l.action)+\"</td><td>\"+badge(l.success?\"SUCCESS\":\"FAILED\")+'</td><td class=\"mono\">'+esc(l.ip||\"\")+'</td><td class=\"clip\" title=\"'+esc(l.detail||\"\")+'\">'+esc(l.detail||\"\")+\"</td></tr>\":\n    \"<tr><td>\"+fdt(l.created_at)+\"</td><td class=\\\"mono\\\">\"+esc(l.method+\" \"+l.path)+'</td><td class=\"mono clip\">'+esc(short(l.device_id||\"-\",8))+\"</td><td>\"+badge(l.status_code<400?\"SUCCESS\":l.status_code<500?\"UNKNOWN\":\"FAILED\").replace(/>[A-Z]+<\\/span>$/,\">\"+l.status_code+\"</span>\")+\"</td><td>\"+esc(l.error_code||\"\")+\"</td><td>\"+(l.duration_ms??\"\")+'</td><td class=\"clip\" title=\"'+esc(l.error_message||\"\")+'\">'+esc(l.error_message||\"\")+\"</td></tr>\").join(\"\")+\"</tbody></table></div>\"+pager(j.total,v.page,50);\n   bindPager(box,v,load)}catch(e){if(e.message!==\"auth\")errState(box,e,load)}}\n load()}\n/* ---------------- health ---------------- */\nasync function pHealth(el){\n loading(el);\n const run=async()=>{try{const j=await api(\"health\");const ok=x=>badge(x?\"SUCCESS\":\"FAILED\").replace(/>[A-Z]+<\\/span>$/,\">\"+(x?\"OK\":\"FAIL\")+\"</span>\");\n  const a=j.api||{},l24=a.last_24h||{};\n  el.innerHTML='<div class=\"row\" style=\"justify-content:space-between;margin-bottom:12px\"><span style=\"color:var(--muted)\">'+esc(t(\"updatedAt\"))+\": \"+fdt(j.time)+\" · v\"+esc(j.version)+'</span></div><div class=\"grid two\">'+\n   '<div class=\"card\"><h2>'+esc(t(\"hWorker\"))+\"</h2>\"+ok(j.worker.ok)+'<div class=\"kv\" style=\"margin-top:12px\"><b>Colo</b><span>'+esc(j.worker.colo||\"-\")+\"</span><b>\"+esc(t(\"adminOk\"))+\"</b><span>\"+ok(j.config.admin_secret_set)+\"</span><b>\"+esc(t(\"tokenOk\"))+\"</b><span>\"+ok(j.config.token_secret_ok)+\"</span><b>\"+esc(t(\"license\"))+\"</b><span>\"+esc(j.config.license_check)+\"</span></div></div>\"+\n   '<div class=\"card\"><h2>'+esc(t(\"hDb\"))+\"</h2>\"+ok(j.db.ok)+'<div class=\"kv\" style=\"margin-top:12px\"><b>'+esc(t(\"hLat\"))+\"</b><span>\"+(j.db.latency_ms!=null?j.db.latency_ms+\" ms\":\"-\")+\"</span>\"+(j.db.missing_tables&&j.db.missing_tables.length?\"<b>\"+esc(t(\"hMissing\"))+\"</b><span>\"+esc(j.db.missing_tables.join(\", \"))+\"</span>\":\"\")+(j.db.error?\"<b>\"+esc(t(\"error\"))+\"</b><span>\"+esc(j.db.error)+\"</span>\":\"\")+Object.entries(j.db.counts||{}).map(([k,v])=>\"<b>\"+esc(k)+\"</b><span>\"+num(v)+\"</span>\").join(\"\")+\"</div></div>\"+\n   '<div class=\"card\"><h2>'+esc(t(\"hApi\"))+'</h2><div class=\"kv\"><b>'+esc(t(\"hLast\"))+\"</b><span>\"+(a.last_success_at?fdt(a.last_success_at):esc(t(\"never\")))+\"</span><b>Total</b><span>\"+num(l24.total)+\"</span><b>2xx/3xx</b><span>\"+num(l24.ok)+\"</span><b>4xx</b><span>\"+num(l24.client_err)+\"</span><b>5xx</b><span>\"+num(l24.server_err)+\"</span></div></div>\"+\n   '<div class=\"card\"><h2>'+esc(t(\"hDbErr\"))+\"</h2>\"+((j.db.query_errors||[]).length?j.db.query_errors.map(e=>'<div class=\"mono\">'+fdt(e.created_at)+\" \"+esc(e.path)+\" — \"+esc(e.error_message||\"\")+\"</div>\").join(\"\"):'<div class=\"state\">'+esc(t(\"empty\"))+\"</div>\")+\"</div></div>\"+\n   '<div class=\"card\"><h2>'+esc(t(\"hErrs\"))+\"</h2>\"+((a.recent_errors||[]).length?'<div class=\"tw\"><table><tbody>'+a.recent_errors.map(e=>\"<tr><td>\"+fdt(e.created_at)+'</td><td class=\"mono\">'+esc(e.method+\" \"+e.path)+\"</td><td>\"+e.status_code+\"</td><td>\"+esc(e.error_code||\"\")+\"</td></tr>\").join(\"\")+\"</tbody></table></div>\":'<div class=\"state\">'+esc(t(\"empty\"))+\"</div>\")+\"</div>\"\n  }catch(e){if(e.message!==\"auth\")errState(el,e,run)}};\n run()}\n/* ---------------- boot ---------------- */\n$(\"loginBtn\").onclick=doLogin;$(\"secret\").addEventListener(\"keydown\",e=>{if(e.key===\"Enter\")doLogin()});\n$(\"logout\").onclick=async()=>{try{await api(\"logout\",{body:{}})}catch(e){}showLogin()};\n$(\"refresh\").onclick=()=>render();$(\"lang\").onclick=$(\"lgLang\").onclick=toggleLang;$(\"theme\").onclick=$(\"lgTheme\").onclick=toggleTheme;\n$(\"burger\").onclick=()=>$(\"side\").classList.toggle(\"open\");\n$(\"gsearch\").addEventListener(\"keydown\",e=>{if(e.key===\"Enter\"){view.chunks={q:e.target.value.trim(),status:\"\",device_id:\"\",file_id:\"\",from:\"\",to:\"\",page:1};e.target.value=\"\";go(\"chunks\")}});\nsetTheme(localStorage.getItem(\"theme\")||(matchMedia(\"(prefers-color-scheme: dark)\").matches?\"dark\":\"light\"));\napplyI18n();\napi(\"session\").then(showApp).catch(()=>showLogin());\n</script>\n</body>\n</html>\n";

export default {
  async fetch(request, env, ctx) {
    return handle(request, env, ctx, DASHBOARD_HTML);
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(scheduled(env));
  },
};

// /api/account — web-only Storocia accounts (Cloudflare Pages Function).
//
//   GET  /api/account                         -> current user ("me") or 401
//   POST /api/account {action:"register", email, displayName, password,
//                      "cf-turnstile-response"} -> 201 + session cookie
//   POST /api/account {action:"login", email, password,
//                      "cf-turnstile-response"} -> 200 + session cookie
//   POST /api/account {action:"logout"}       -> 200, session revoked
//   POST /api/account {action:"change-password", currentPassword, newPassword}
//   POST /api/account {action:"delete-account", password, confirm:"DELETE"}
//
// Every POST mutation must send header  x-storocia-request: 1  and come from
// an allowed Origin/Referer host. That custom header forces a CORS preflight
// for cross-site callers (which we never approve), so together with
// SameSite=Lax cookies it is the CSRF defence. JSON bodies only, size-capped.
//
// Passwords: PBKDF2-HMAC-SHA256 via WebCrypto, 16-byte per-user salt,
// PBKDF2_ITERATIONS below, iteration count stored per user so it can be
// raised later (login transparently rehashes when the stored count is
// lower). 100,000 is the Workers-feasible floor: OWASP currently suggests
// 600,000 for PBKDF2-HMAC-SHA256, but Pages Functions on the free plan have
// a tight CPU budget and a login must also do Turnstile + D1; 100k native
// PBKDF2 is the strongest setting we can run on every login without risking
// CPU-limit failures. Raise it (one constant) if the plan allows.
//
// Sessions: 32 random bytes, only the SHA-256 hash is stored in D1, cookie
// storocia_session (HttpOnly, Secure, SameSite=Lax, Path=/, 30 days).
//
// Honest blocker: there is NO mail sender configured, so there is no email
// verification and no password-reset email. users.email_verified stays 0.
// Do not build UI that claims otherwise.
//
// Errors are generic where enumeration matters (unknown email vs wrong
// password vs duplicate registration are indistinguishable), a dummy PBKDF2
// run keeps unknown-user timing close to wrong-password timing, and no
// password/token/secret is ever logged or returned.
const PBKDF2_ITERATIONS = 100000;
const SESSION_MAX_AGE = 30 * 24 * 60 * 60; // 30 days, seconds
const MAX_BODY = 8192; // bytes; account payloads are tiny
const RATE_WINDOW = 15 * 60; // seconds
const RATE_MAX_FAILS = 10; // per ip+email+action in the window
const RATE_MAX_IP_FAILS = 50; // per ip+action across emails (spray defence)
const COOKIE_NAME = "storocia_session";

// Dummy credential for unknown-user logins: same PBKDF2 cost, never matches.
const DUMMY_SALT_B64 = "AAAAAAAAAAAAAAAAAAAAAA"; // 16 zero bytes, base64url
const DUMMY_HASH_B64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 32 zero bytes

const SECURITY_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
  "cross-origin-resource-policy": "same-origin",
};

function json(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...SECURITY_HEADERS, ...extraHeaders },
  });
}
const fail = (msg, status = 400, extraHeaders) =>
  json({ ok: false, error: msg }, status, extraHeaders);

// ---------- encoding / crypto helpers ----------
const enc = new TextEncoder();
function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function unb64url(str) {
  const s = String(str).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(s + "=".repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
async function sha256Hex(text) {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text))));
}
function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
async function pbkdf2(password, saltBytes, iterations) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
    key,
    256,
  );
  return new Uint8Array(bits);
}
async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(password, salt, PBKDF2_ITERATIONS);
  return { hash: b64url(hash), salt: b64url(salt), iterations: PBKDF2_ITERATIONS };
}
async function verifyPassword(password, storedHashB64, storedSaltB64, iterations) {
  const derived = await pbkdf2(password, unb64url(storedSaltB64), iterations);
  return constantTimeEqual(derived, unb64url(storedHashB64));
}

// ---------- validation ----------
function normalizeEmail(raw) {
  return String(raw || "").trim().toLowerCase();
}
function validateEmail(email) {
  if (email.length < 3 || email.length > 254) return false;
  const at = email.lastIndexOf("@");
  if (at < 1 || at > 64) return false;
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email);
}
function normalizeDisplayName(raw) {
  return String(raw || "").trim().replace(/\s+/g, " ");
}
function validateDisplayName(name) {
  return name.length >= 1 && name.length <= 40 && !/[\u0000-\u001f\u007f<>]/.test(name);
}
function validatePassword(pw) {
  return typeof pw === "string" && pw.length >= 10 && pw.length <= 128;
}

// ---------- origin / CSRF guard ----------
// Allowed hosts: the live site, www, this Pages project + its preview
// deployments (<hash>.storocia.pages.dev), and localhost for dev. Note this
// is deliberately tighter than publish.js's "*.pages.dev": any other
// pages.dev site must not be able to drive account mutations.
function isAllowedHost(hostname) {
  const h = String(hostname || "").toLowerCase();
  return (
    h === "storocia.us.ci" ||
    h === "www.storocia.us.ci" ||
    h === "storocia.pages.dev" ||
    h.endsWith(".storocia.pages.dev") ||
    h === "localhost" ||
    h === "127.0.0.1"
  );
}
function originOk(request) {
  const raw = request.headers.get("origin") || request.headers.get("referer") || "";
  if (!raw) return false;
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" && u.hostname !== "localhost" && u.hostname !== "127.0.0.1")
      return false;
    return isAllowedHost(u.hostname);
  } catch {
    return false;
  }
}
function mutationGuard(request) {
  if (request.headers.get("x-storocia-request") !== "1") return false;
  return originOk(request);
}

// ---------- cookies / sessions ----------
function parseCookies(request) {
  const out = {};
  for (const part of String(request.headers.get("cookie") || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
const sessionCookie = (token) =>
  `${COOKIE_NAME}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_MAX_AGE}`;
const clearCookie = () =>
  `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`;

async function createSession(env, userId) {
  const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const now = new Date();
  const expires = new Date(now.getTime() + SESSION_MAX_AGE * 1000);
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_seen_at) VALUES (?,?,?,?,?)",
  )
    .bind(await sha256Hex(token), userId, now.toISOString(), expires.toISOString(), now.toISOString())
    .run();
  return token;
}
async function currentUser(request, env) {
  const token = parseCookies(request)[COOKIE_NAME];
  if (!token || token.length > 128) return null;
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(
    `SELECT u.id, u.email, u.display_name, u.email_verified, u.created_at,
            s.expires_at, s.last_seen_at
       FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ?`,
  )
    .bind(tokenHash)
    .first();
  if (!row) return null;
  const now = new Date();
  if (new Date(row.expires_at) <= now) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
    return null;
  }
  // Touch last_seen at most hourly to avoid a D1 write on every request.
  if (now - new Date(row.last_seen_at) > 60 * 60 * 1000) {
    await env.DB.prepare("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?")
      .bind(now.toISOString(), tokenHash)
      .run();
  }
  return { user: row, tokenHash };
}
const publicUser = (u) => ({
  id: u.id,
  email: u.email,
  displayName: u.display_name,
  emailVerified: Boolean(u.email_verified),
  createdAt: u.created_at,
});

// ---------- rate limiting ----------
// Bucket keys are HMAC-SHA256 keyed with TURNSTILE_SECRET when present (it is
// already a server secret; domain-separated by the "storocia-rate-v1"
// prefix), falling back to plain SHA-256 of a domain-separated string.
// Either way raw IPs/emails are never stored. Note: a plain SHA-256 of an
// IPv4 address would be brute-forceable from a leaked DB, which is exactly
// why the HMAC key matters; rotating the secret simply resets buckets.
async function bucketHash(env, text) {
  const material = "storocia-rate-v1|" + text;
  if (env.TURNSTILE_SECRET) {
    const key = await crypto.subtle.importKey(
      "raw",
      enc.encode(env.TURNSTILE_SECRET),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    return hex(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(material))));
  }
  return sha256Hex(material);
}
function clientIp(request) {
  // CF-Connecting-IP is set by Cloudflare at the edge and cannot be spoofed
  // through it; the fallbacks only matter for local dev.
  return (
    request.headers.get("CF-Connecting-IP") ||
    String(request.headers.get("x-forwarded-for") || "").split(",")[0].trim() ||
    "unknown"
  );
}
async function rateKeys(env, request, email, action) {
  const ip = clientIp(request);
  return {
    bucket: await bucketHash(env, `${ip}|${email}|${action}`),
    ip: await bucketHash(env, `${ip}|${action}`),
    email: await bucketHash(env, email),
  };
}
async function rateLimited(env, keys, countSuccesses = false) {
  const since = Math.floor(Date.now() / 1000) - RATE_WINDOW;
  const cond = countSuccesses ? "" : " AND success = 0";
  const bucketRow = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM auth_attempts WHERE bucket_hash = ? AND attempted_at > ?${cond}`,
  )
    .bind(keys.bucket, since)
    .first();
  if (bucketRow && bucketRow.n >= RATE_MAX_FAILS) return true;
  const ipRow = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM auth_attempts WHERE ip_hash = ? AND attempted_at > ? AND success = 0`,
  )
    .bind(keys.ip, since)
    .first();
  return Boolean(ipRow && ipRow.n >= RATE_MAX_IP_FAILS);
}
async function recordAttempt(env, keys, action, success) {
  await env.DB.prepare(
    "INSERT INTO auth_attempts (id, bucket_hash, ip_hash, email_hash, action, success, attempted_at) VALUES (?,?,?,?,?,?,?)",
  )
    .bind(
      crypto.randomUUID(),
      keys.bucket,
      keys.ip,
      keys.email,
      action,
      success ? 1 : 0,
      Math.floor(Date.now() / 1000),
    )
    .run();
  // Opportunistic cleanup of rows older than a day.
  if (Math.random() < 0.05) {
    try {
      await env.DB.prepare("DELETE FROM auth_attempts WHERE attempted_at < ?")
        .bind(Math.floor(Date.now() / 1000) - 86400)
        .run();
    } catch {}
  }
}
async function clearFails(env, keys) {
  await env.DB.prepare("DELETE FROM auth_attempts WHERE bucket_hash = ? AND success = 0")
    .bind(keys.bucket)
    .run();
}
const tooMany = () =>
  fail("Too many attempts. Please wait a few minutes and try again.", 429, {
    "retry-after": String(RATE_WINDOW),
  });

// ---------- Turnstile ----------
async function verifyTurnstile(request, env, token, expectedAction) {
  if (!token || typeof token !== "string" || token.length > 4096) return false;
  const body = new FormData();
  body.append("secret", env.TURNSTILE_SECRET);
  body.append("response", token);
  const ip = request.headers.get("CF-Connecting-IP");
  if (ip) body.append("remoteip", ip);
  let outcome;
  try {
    const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body,
    });
    outcome = await r.json();
  } catch {
    return null; // service unreachable -> caller returns 502
  }
  if (!outcome.success) return false;
  const host = String(outcome.hostname || "").toLowerCase();
  // Same hostname policy as publish.js, plus localhost for dev widgets.
  const hostOk =
    host === "storocia.us.ci" ||
    host === "www.storocia.us.ci" ||
    host.endsWith(".pages.dev") ||
    host === "localhost" ||
    host === "127.0.0.1";
  if (!hostOk) return false;
  if (outcome.action && outcome.action !== expectedAction) return false;
  return true;
}

// ---------- body parsing ----------
async function readJsonBody(request) {
  const ct = String(request.headers.get("content-type") || "").toLowerCase();
  if (!ct.includes("application/json")) return { error: fail("Expected a JSON body.", 415) };
  const len = Number(request.headers.get("content-length") || 0);
  if (len > MAX_BODY) return { error: fail("Request too large.", 413) };
  let text;
  try {
    text = await request.text();
  } catch {
    return { error: fail("Expected a JSON body.") };
  }
  if (text.length > MAX_BODY) return { error: fail("Request too large.", 413) };
  try {
    const body = JSON.parse(text);
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("shape");
    return { body };
  } catch {
    return { error: fail("Expected a JSON body.") };
  }
}

// ---------- actions ----------
async function register(request, env, body) {
  const email = normalizeEmail(body.email);
  const displayName = normalizeDisplayName(body.displayName);
  const password = body.password;
  if (!validateEmail(email)) return fail("Please enter a valid email address.");
  if (!validateDisplayName(displayName))
    return fail("Display name is required (max 40 characters).");
  if (!validatePassword(password))
    return fail("Password must be 10–128 characters.");
  if (password.toLowerCase() === email || password.toLowerCase() === email.split("@")[0])
    return fail("Password must not be your email address.");

  const keys = await rateKeys(env, request, email, "register");
  if (await rateLimited(env, keys, true)) return tooMany();
  const ts = await verifyTurnstile(
    request,
    env,
    body["cf-turnstile-response"],
    "account-register",
  );
  if (ts === null) return fail("Verification service unreachable. Try again.", 502);
  if (!ts) return fail("Verification failed. Please try again.", 403);

  // Hash before insert so a duplicate-email attempt costs the same as a
  // successful registration (timing must not confirm existence).
  const cred = await hashPassword(password);
  const now = new Date().toISOString();
  const id = crypto.randomUUID();
  try {
    await env.DB.prepare(
      `INSERT INTO users (id, email, display_name, password_hash, password_salt,
                          password_iterations, email_verified, created_at, updated_at)
       VALUES (?,?,?,?,?,?,0,?,?)`,
    )
      .bind(id, email, displayName, cred.hash, cred.salt, cred.iterations, now, now)
      .run();
  } catch {
    await recordAttempt(env, keys, "register", false);
    // Generic: never confirm whether the email is already registered.
    return fail(
      "We couldn't create that account. Check your details, or sign in if you already have an account.",
      400,
    );
  }
  await recordAttempt(env, keys, "register", true);
  const token = await createSession(env, id);
  return json(
    {
      ok: true,
      user: { id, email, displayName, emailVerified: false, createdAt: now },
    },
    201,
    { "set-cookie": sessionCookie(token) },
  );
}

async function login(request, env, body) {
  const email = normalizeEmail(body.email);
  const password = body.password;
  if (!validateEmail(email) || typeof password !== "string" || password.length > 128)
    return fail("Email or password is incorrect.", 401);

  const keys = await rateKeys(env, request, email, "login");
  if (await rateLimited(env, keys)) return tooMany();
  const ts = await verifyTurnstile(request, env, body["cf-turnstile-response"], "account-login");
  if (ts === null) return fail("Verification service unreachable. Try again.", 502);
  if (!ts) return fail("Verification failed. Please try again.", 403);

  const user = await env.DB.prepare(
    "SELECT id, email, display_name, email_verified, created_at, password_hash, password_salt, password_iterations FROM users WHERE email = ?",
  )
    .bind(email)
    .first();
  // Unknown user: run the same PBKDF2 against a dummy credential.
  const ok = user
    ? await verifyPassword(password, user.password_hash, user.password_salt, user.password_iterations)
    : await verifyPassword(password, DUMMY_HASH_B64, DUMMY_SALT_B64, PBKDF2_ITERATIONS);
  if (!user || !ok) {
    await recordAttempt(env, keys, "login", false);
    return fail("Email or password is incorrect.", 401);
  }
  await clearFails(env, keys);
  const now = new Date().toISOString();
  // Transparent upgrade if the iteration count is raised in future.
  if (user.password_iterations < PBKDF2_ITERATIONS) {
    const cred = await hashPassword(password);
    await env.DB.prepare(
      "UPDATE users SET password_hash = ?, password_salt = ?, password_iterations = ?, last_login_at = ?, updated_at = ? WHERE id = ?",
    )
      .bind(cred.hash, cred.salt, cred.iterations, now, now, user.id)
      .run();
  } else {
    await env.DB.prepare("UPDATE users SET last_login_at = ? WHERE id = ?")
      .bind(now, user.id)
      .run();
  }
  const token = await createSession(env, user.id);
  return json({ ok: true, user: publicUser(user) }, 200, {
    "set-cookie": sessionCookie(token),
  });
}

async function logout(request, env) {
  const token = parseCookies(request)[COOKIE_NAME];
  if (token && token.length <= 128) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?")
      .bind(await sha256Hex(token))
      .run();
  }
  // Idempotent and generic whether or not a session existed.
  return json({ ok: true }, 200, { "set-cookie": clearCookie() });
}

async function changePassword(request, env, body) {
  const session = await currentUser(request, env);
  if (!session) return fail("Not signed in.", 401);
  const { currentPassword, newPassword } = body;
  if (typeof currentPassword !== "string" || currentPassword.length > 128)
    return fail("Current password is incorrect.", 401);
  if (!validatePassword(newPassword)) return fail("New password must be 10–128 characters.");
  if (newPassword === currentPassword)
    return fail("New password must be different from the current password.");

  const keys = await rateKeys(env, request, session.user.email, "change-password");
  if (await rateLimited(env, keys)) return tooMany();
  const cred = await env.DB.prepare(
    "SELECT password_hash, password_salt, password_iterations FROM users WHERE id = ?",
  )
    .bind(session.user.id)
    .first();
  const ok =
    cred &&
    (await verifyPassword(
      currentPassword,
      cred.password_hash,
      cred.password_salt,
      cred.password_iterations,
    ));
  if (!ok) {
    await recordAttempt(env, keys, "change-password", false);
    return fail("Current password is incorrect.", 401);
  }
  await clearFails(env, keys);
  const next = await hashPassword(newPassword);
  const now = new Date().toISOString();
  await env.DB.prepare(
    "UPDATE users SET password_hash = ?, password_salt = ?, password_iterations = ?, updated_at = ? WHERE id = ?",
  )
    .bind(next.hash, next.salt, next.iterations, now, session.user.id)
    .run();
  // Revoke every existing session (other devices included) and rotate the
  // current one: the response sets a fresh cookie.
  await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(session.user.id).run();
  const token = await createSession(env, session.user.id);
  return json({ ok: true }, 200, { "set-cookie": sessionCookie(token) });
}

async function deleteAccount(request, env, body) {
  const session = await currentUser(request, env);
  if (!session) return fail("Not signed in.", 401);
  if (body.confirm !== "DELETE")
    return fail('Please confirm by typing DELETE.');
  const password = body.password;
  if (typeof password !== "string" || password.length > 128)
    return fail("Password is incorrect.", 401);

  const keys = await rateKeys(env, request, session.user.email, "delete-account");
  if (await rateLimited(env, keys)) return tooMany();
  const cred = await env.DB.prepare(
    "SELECT password_hash, password_salt, password_iterations FROM users WHERE id = ?",
  )
    .bind(session.user.id)
    .first();
  const ok =
    cred &&
    (await verifyPassword(password, cred.password_hash, cred.password_salt, cred.password_iterations));
  if (!ok) {
    await recordAttempt(env, keys, "delete-account", false);
    return fail("Password is incorrect.", 401);
  }
  // Explicit deletes (not relying only on FK cascade, which depends on
  // PRAGMA foreign_keys): repo apps -> repos -> records -> zones ->
  // sessions -> user. Requires schema-repos.sql to have been run before
  // this code is deployed (see REPOS.md deploy order).
  await env.DB.batch([
    env.DB.prepare(
      "DELETE FROM repo_apps WHERE repo_id IN (SELECT id FROM repos WHERE user_id = ?)",
    ).bind(session.user.id),
    env.DB.prepare("DELETE FROM repos WHERE user_id = ?").bind(session.user.id),
    env.DB.prepare(
      "DELETE FROM dns_records WHERE zone_id IN (SELECT id FROM connected_domains WHERE user_id = ?)",
    ).bind(session.user.id),
    env.DB.prepare("DELETE FROM connected_domains WHERE user_id = ?").bind(session.user.id),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(session.user.id),
    env.DB.prepare("DELETE FROM users WHERE id = ?").bind(session.user.id),
  ]);
  return json({ ok: true }, 200, { "set-cookie": clearCookie() });
}

// ---------- routing ----------
export async function onRequest({ request, env }) {
  try {
    if (request.method === "GET") {
      if (!env.DB) return fail("Accounts are not configured yet.", 503);
      // Read-only, but still refuse cross-site origins that identify
      // themselves; SameSite=Lax already keeps the cookie off cross-site
      // subresource requests.
      if ((request.headers.get("origin") || request.headers.get("referer")) && !originOk(request))
        return fail("Not signed in.", 401);
      const session = await currentUser(request, env);
      if (!session) return fail("Not signed in.", 401);
      return json({ ok: true, user: publicUser(session.user) });
    }
    if (request.method !== "POST")
      return fail("Method not allowed.", 405, { allow: "GET, POST" });
    if (!mutationGuard(request)) return fail("Request not allowed.", 403);
    if (!env.DB) return fail("Accounts are not configured yet.", 503);

    const { body, error } = await readJsonBody(request);
    if (error) return error;
    const action = String(body.action || "");
    if (action === "register" || action === "login") {
      if (!env.TURNSTILE_SECRET) return fail("Verification is not configured yet.", 503);
      return action === "register"
        ? await register(request, env, body)
        : await login(request, env, body);
    }
    if (action === "logout") return await logout(request, env);
    if (action === "change-password") return await changePassword(request, env, body);
    if (action === "delete-account") return await deleteAccount(request, env, body);
    return fail("Unknown action.");
  } catch {
    // Never leak internals (or anything secret) in an error response.
    return fail("Something went wrong. Try again.", 500);
  }
}

// Pure helpers exported for the node test harness; unused by Pages routing.
export const _test = {
  PBKDF2_ITERATIONS,
  normalizeEmail,
  validateEmail,
  normalizeDisplayName,
  validateDisplayName,
  validatePassword,
  isAllowedHost,
  parseCookies,
  constantTimeEqual,
  hashPassword,
  verifyPassword,
};

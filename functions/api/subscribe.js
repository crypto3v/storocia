// POST /api/subscribe — real opt-in for services by us (Storocia / Koko).
// Requires explicit consent=true, a valid email, services allowlist, and a
// Cloudflare Turnstile token (action "subscribe") verified server-side with
// env TURNSTILE_SECRET (same widget/secret as Publish; hostnames
// storocia.us.ci / www.storocia.us.ci / *.pages.dev). Stores in D1 binding
// DB, table subscribers. Duplicate email updates services + consent time
// (upsert) and returns the same generic success — no enumeration leak
// (response never reveals whether the email was already subscribed).
const SERVICES = ["storocia", "koko"];
const MAX_BODY = 4096; // bytes; a subscribe payload is tiny

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}
const fail = (msg, status = 400) => json({ error: msg }, status);

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function onRequestPost({ request, env }) {
  if (!env.TURNSTILE_SECRET) return fail("Verification is not configured yet.", 503);
  if (!env.DB) return fail("Subscriptions are not configured yet.", 503);

  const len = Number(request.headers.get("content-length") || 0);
  if (len > MAX_BODY) return fail("Request too large.", 413);
  let body;
  try {
    const text = await request.text();
    if (text.length > MAX_BODY) return fail("Request too large.", 413);
    body = JSON.parse(text);
  } catch {
    return fail("Expected a JSON body.");
  }

  // --- explicit consent + field validation (before Turnstile, cheap first) ---
  if (body.consent !== true) return fail("Please tick the consent box first.");
  const email = String(body.email || "").trim().toLowerCase();
  if (
    email.length < 3 || email.length > 254 ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)
  ) return fail("Please enter a valid email address.");
  const rawServices = Array.isArray(body.services) ? body.services : [];
  const services = [...new Set(rawServices.map((s) => String(s).toLowerCase()))]
    .filter((s) => SERVICES.includes(s));
  if (!services.length || services.length !== new Set(rawServices).size)
    return fail("Choose at least one service.");

  // --- real Turnstile verification (server-side, single-use token) ---
  const token = String(body["cf-turnstile-response"] || "");
  if (!token) return fail("Complete the verification above.");
  if (token.length > 4096) return fail("Verification failed. Please try again.", 403);
  const verifyBody = new FormData();
  verifyBody.append("secret", env.TURNSTILE_SECRET);
  verifyBody.append("response", token);
  const ip = request.headers.get("CF-Connecting-IP");
  if (ip) verifyBody.append("remoteip", ip);
  let outcome;
  try {
    const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body: verifyBody,
    });
    outcome = await r.json();
  } catch {
    return fail("Verification service unreachable. Try again.", 502);
  }
  if (!outcome.success) return fail("Verification failed. Please try again.", 403);
  const host = String(outcome.hostname || "");
  const hostOk =
    host === "storocia.us.ci" || host === "www.storocia.us.ci" || host.endsWith(".pages.dev");
  if (!hostOk) return fail("Verification failed for this site.", 403);
  if (outcome.action && outcome.action !== "subscribe") return fail("Verification failed.", 403);

  // --- store / update in D1. Unsubscribe token: random, only its SHA-256
  // hash is stored; the raw token is for a future unsubscribe link and is
  // never returned to the browser. On duplicate, rotate token + update. ---
  const now = new Date().toISOString();
  const tokenHash = await sha256Hex(crypto.randomUUID() + "." + crypto.randomUUID());
  try {
    await env.DB.prepare(
      `INSERT INTO subscribers (email, services, status, consent_at, unsubscribe_token_hash)
       VALUES (?, ?, 'subscribed', ?, ?)
       ON CONFLICT(email) DO UPDATE SET
         services = excluded.services,
         status = 'subscribed',
         consent_at = excluded.consent_at,
         unsubscribe_token_hash = excluded.unsubscribe_token_hash`
    ).bind(email, JSON.stringify(services), now, tokenHash).run();
  } catch {
    return fail("Something went wrong. Try again.", 502);
  }
  // Generic success either way: does not reveal prior subscription state.
  return json({ ok: true }, 201);
}

export async function onRequest({ request }) {
  if (request.method !== "POST") return fail("Method not allowed.", 405);
}

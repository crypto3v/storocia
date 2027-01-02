// POST /api/publish — link-only Publish submission (no file upload/storage).
// Verifies Cloudflare Turnstile server-side (secret only from env binding
// TURNSTILE_SECRET), validates fields + https icon/package links, and stores
// ONLY the metadata row (status "pending-review") in D1 binding DB
// (database "storocia"). The .deb/.ipa and icon stay hosted wherever the
// submitter linked them; nothing is uploaded, chunked, or stored here, and
// nothing is auto-listed. Links are shape-checked only — never fetched
// server-side (no SSRF surface, no fake "verified download" claim); review
// must open the links and check the real file before listing.
const CATEGORIES = ["Tweaks", "Browsers", "Games", "Utilities", "TVs", "Themes"];
const MIN_IOS = ["6", "7", "8", "9"];
const MAX_URL = 2048;

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}
const fail = (msg, status = 400) => json({ error: msg }, status);

// Accept what people actually type: "1.7.8", "v1.7.8", "1.7.8+8",
// "1.7.8-935", "1.7.8 (8)". Stored normalized, without the leading v.
// The form placeholder "1.0.0" is only an example, not a required value.
export function normalizeVersion(raw) {
  let v = String(raw || "").trim().replace(/^[vV](?=[0-9])/, "");
  v = v.replace(/\s*\(([0-9A-Za-z.-]+)\)\s*$/, "+$1"); // "1.7.8 (8)" -> "1.7.8+8"
  v = v.replace(/\s+/g, "");
  return /^[0-9]+(\.[0-9]+)*([-.+~][0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$/.test(v) && v.length <= 32
    ? v
    : null;
}

// https link with a real hostname and the expected file extension in the
// path (query strings allowed, e.g. signed/GitHub release URLs).
export function checkLink(raw, exts) {
  const s = String(raw || "").trim();
  if (!s || s.length > MAX_URL) return null;
  let u;
  try {
    u = new URL(s);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" || u.username || u.password) return null;
  if (!u.hostname.includes(".") || u.hostname.endsWith(".local")) return null;
  const path = u.pathname.toLowerCase();
  const ext = exts.find((e) => path.endsWith("." + e));
  return ext ? { url: u.href, ext } : null;
}

export async function onRequestPost({ request, env }) {
  if (!env.TURNSTILE_SECRET) return fail("Verification is not configured yet.", 503);
  if (!env.DB) return fail("Submissions are not configured yet.", 503);

  let form;
  try {
    form = await request.formData();
  } catch {
    return fail("Expected a form submission.");
  }

  // --- real Turnstile verification (server-side, single-use token) ---
  const token = String(form.get("cf-turnstile-response") || "");
  if (!token) return fail("Please complete the verification before publishing.");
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
  if (outcome.action && outcome.action !== "publish") return fail("Verification failed.", 403);

  // --- field validation ---
  const name = String(form.get("name") || "").trim();
  const bundleId = String(form.get("bundleId") || "").trim();
  const version = normalizeVersion(form.get("version"));
  const description = String(form.get("description") || "").trim();
  const minIos = String(form.get("minIos") || "").trim();
  const category = String(form.get("category") || "").trim();
  if (!name || name.length > 80) return fail("App name is required (max 80 characters).");
  if (!/^[A-Za-z0-9][A-Za-z0-9-]*(\.[A-Za-z0-9][A-Za-z0-9-]*)+$/.test(bundleId) || bundleId.length > 128)
    return fail("Bundle ID must look like com.you.yourapp.");
  if (!version) return fail("Version must look like 1.0.0.");
  if (description.length < 10 || description.length > 2000)
    return fail("Description must be 10–2000 characters.");
  if (!MIN_IOS.includes(minIos)) return fail("Minimum iOS must be 6, 7, 8 or 9.");
  if (!CATEGORIES.includes(category)) return fail("Unknown category.");

  // --- link validation (no upload, no storage, no server-side fetch) ---
  const pkg = checkLink(form.get("packageUrl"), ["deb", "ipa"]);
  if (!pkg) return fail("Paste an https link to a .deb or .ipa file.");
  const icon = checkLink(form.get("iconUrl"), ["png", "jpg", "jpeg", "webp"]);
  if (!icon) return fail("Paste an https link to a PNG, JPEG or WebP icon.");

  // --- store metadata only, pending review ---
  const id = crypto.randomUUID();
  const submittedAt = new Date().toISOString();
  const meta = {
    id, status: "pending-review", submittedAt, storage: "link-only",
    name, bundleId, version, description, minIos, category,
    package: { url: pkg.url, ext: pkg.ext },
    icon: { url: icon.url, ext: icon.ext },
  };
  try {
    // Self-heal if the submissions table was never created in live D1
    // (a missing table was one possible cause of the old storage failure).
    // Legacy size/sha256 columns stay 0/'' — unknown for a link, never invented.
    await env.DB.batch([
      env.DB.prepare(
        `CREATE TABLE IF NOT EXISTS submissions (
          id TEXT PRIMARY KEY, status TEXT NOT NULL DEFAULT 'pending-review',
          submitted_at TEXT NOT NULL, name TEXT NOT NULL, bundle_id TEXT NOT NULL,
          version TEXT NOT NULL, description TEXT NOT NULL, min_ios TEXT NOT NULL,
          category TEXT NOT NULL, package_ext TEXT NOT NULL, package_name TEXT NOT NULL,
          package_size INTEGER NOT NULL, package_sha256 TEXT NOT NULL,
          icon_ext TEXT NOT NULL, icon_name TEXT NOT NULL,
          icon_size INTEGER NOT NULL, icon_sha256 TEXT NOT NULL,
          metadata_json TEXT NOT NULL)`
      ),
      env.DB.prepare(
        `INSERT INTO submissions
         (id,status,submitted_at,name,bundle_id,version,description,min_ios,category,
          package_ext,package_name,package_size,package_sha256,
          icon_ext,icon_name,icon_size,icon_sha256,metadata_json)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
      ).bind(
        id, meta.status, submittedAt, name, bundleId, version, description,
        minIos, category, pkg.ext, pkg.url, 0, "",
        icon.ext, icon.url, 0, "",
        JSON.stringify(meta)
      ),
    ]);
  } catch (e) {
    console.error("publish storage failed:", e && e.message ? e.message : String(e));
    return fail("Could not save your submission. Try again.", 502);
  }
  return json({ ok: true, id, status: meta.status }, 201);
}

export async function onRequest({ request }) {
  if (request.method !== "POST") return fail("Method not allowed.", 405);
}

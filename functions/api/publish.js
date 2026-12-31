// POST /api/publish — real Publish upload.
// Verifies Cloudflare Turnstile server-side (secret only from env binding
// TURNSTILE_SECRET), validates fields/files, stores metadata + package/icon
// files in D1 binding DB (database "storocia") as chunked BLOB rows with
// status "pending-review". Nothing is auto-listed or publicly downloadable.
// D1 instead of R2 so no payment method/card is needed. D1 free tier is
// 5 GB total storage (500 MB max per database) and has per-row size limits,
// so files are split into <=768 KiB chunks and package cap is 20 MiB.
// D1 is a database, not object storage: fine for small legacy packages,
// not ideal for large files / many submissions.
const MAX_PACKAGE = 20 * 1024 * 1024; // 20 MiB
const MAX_ICON = 2 * 1024 * 1024; // 2 MiB
const CHUNK = 768 * 1024; // <=900KB, safely under D1 row limits
const CATEGORIES = ["Tweaks", "Browsers", "Games", "Utilities", "TVs", "Themes"];
const MIN_IOS = ["6", "7", "8", "9"];

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}
const fail = (msg, status = 400) => json({ error: msg }, status);

async function head(file, n) {
  return new Uint8Array(await file.slice(0, n).arrayBuffer());
}
const startsWith = (bytes, sig) => sig.every((b, i) => bytes[i] === b);

async function sha256Hex(file) {
  const digest = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function onRequestPost({ request, env }) {
  if (!env.TURNSTILE_SECRET) return fail("Verification is not configured yet.", 503);
  if (!env.DB) return fail("Upload storage is not configured yet.", 503);

  let form;
  try {
    form = await request.formData();
  } catch {
    return fail("Expected a multipart form upload.");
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
  const version = String(form.get("version") || "").trim();
  const description = String(form.get("description") || "").trim();
  const minIos = String(form.get("minIos") || "").trim();
  const category = String(form.get("category") || "").trim();
  if (!name || name.length > 80) return fail("App name is required (max 80 characters).");
  if (!/^[A-Za-z0-9][A-Za-z0-9-]*(\.[A-Za-z0-9][A-Za-z0-9-]*)+$/.test(bundleId) || bundleId.length > 128)
    return fail("Bundle ID must look like com.you.yourapp.");
  if (!/^[0-9]+(\.[0-9A-Za-z-]+)*$/.test(version) || version.length > 32)
    return fail("Version must look like 1.0.0.");
  if (description.length < 10 || description.length > 2000)
    return fail("Description must be 10–2000 characters.");
  if (!MIN_IOS.includes(minIos)) return fail("Minimum iOS must be 6, 7, 8 or 9.");
  if (!CATEGORIES.includes(category)) return fail("Unknown category.");

  // --- file validation: extension + magic bytes + size ---
  const pkg = form.get("package");
  const icon = form.get("icon");
  if (!pkg || typeof pkg === "string" || !pkg.size) return fail("Choose a .deb / .ipa file.");
  if (!icon || typeof icon === "string" || !icon.size) return fail("Choose an app icon.");
  if (pkg.size > MAX_PACKAGE) return fail("Package is too large (max 20 MiB).", 413);
  if (icon.size > MAX_ICON) return fail("Icon is too large (max 2 MiB).", 413);

  const pkgName = String(pkg.name || "").toLowerCase();
  const pkgHead = await head(pkg, 8);
  let pkgExt = null;
  if (pkgName.endsWith(".deb") && startsWith(pkgHead, [0x21, 0x3c, 0x61, 0x72, 0x63, 0x68, 0x3e])) pkgExt = "deb"; // !<arch>
  if (pkgName.endsWith(".ipa") && startsWith(pkgHead, [0x50, 0x4b, 0x03, 0x04])) pkgExt = "ipa"; // PK zip
  if (!pkgExt) return fail("Package must be a real .deb or .ipa file.");

  const iconHead = await head(icon, 12);
  let iconExt = null;
  if (startsWith(iconHead, [0x89, 0x50, 0x4e, 0x47])) iconExt = "png";
  else if (startsWith(iconHead, [0xff, 0xd8, 0xff])) iconExt = "jpg";
  else if (startsWith(iconHead, [0x52, 0x49, 0x46, 0x46]) && startsWith(iconHead.slice(8), [0x57, 0x45, 0x42, 0x50])) iconExt = "webp";
  if (!iconExt) return fail("Icon must be a PNG, JPEG or WebP image.");

  // --- store in D1, pending review ---
  const id = crypto.randomUUID();
  const submittedAt = new Date().toISOString();
  const pkgBytes = new Uint8Array(await pkg.arrayBuffer());
  const iconBytes = new Uint8Array(await icon.arrayBuffer());
  const meta = {
    id, status: "pending-review", submittedAt,
    name, bundleId, version, description, minIos, category,
    package: { file: `package.${pkgExt}`, originalName: pkg.name, size: pkg.size, sha256: await sha256Hex(pkg) },
    icon: { file: `icon.${iconExt}`, originalName: icon.name, size: icon.size, sha256: await sha256Hex(icon) },
  };
  const stmts = [
    env.DB.prepare(
      `INSERT INTO submissions
       (id,status,submitted_at,name,bundle_id,version,description,min_ios,category,
        package_ext,package_name,package_size,package_sha256,
        icon_ext,icon_name,icon_size,icon_sha256,metadata_json)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
    ).bind(
      id, meta.status, submittedAt, name, bundleId, version, description,
      minIos, category, pkgExt, pkg.name || "", pkg.size, meta.package.sha256,
      iconExt, icon.name || "", icon.size, meta.icon.sha256,
      JSON.stringify(meta)
    ),
  ];
  const chunkStmt = env.DB.prepare(
    "INSERT INTO submission_chunks (submission_id,kind,idx,data) VALUES (?,?,?,?)"
  );
  for (const [kind, bytes] of [["package", pkgBytes], ["icon", iconBytes]]) {
    for (let off = 0, idx = 0; off < bytes.length; off += CHUNK, idx++) {
      // D1 BLOB bind: pass ArrayBuffer slice (copy, not a view on big buffer)
      const slice = bytes.slice(off, Math.min(off + CHUNK, bytes.length));
      stmts.push(chunkStmt.bind(id, kind, idx, slice.buffer));
    }
  }
  try {
    await env.DB.batch(stmts);
  } catch (e) {
    // Best-effort cleanup so a failed batch leaves no orphan metadata.
    try {
      await env.DB.batch([
        env.DB.prepare("DELETE FROM submission_chunks WHERE submission_id=?").bind(id),
        env.DB.prepare("DELETE FROM submissions WHERE id=?").bind(id),
      ]);
    } catch {}
    return fail("Upload storage failed. Try again.", 502);
  }
  return json({ ok: true, id, status: meta.status }, 201);
}

export async function onRequest({ request }) {
  if (request.method !== "POST") return fail("Method not allowed.", 405);
}

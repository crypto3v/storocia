// Shared helpers for Storocia subdomain repos (name.storocia.us.ci).
// Used by functions/api/repos.js (authenticated maker API) and
// functions/_middleware.js (public repo pages). Underscore folder: Pages
// does not route anything under functions/_lib/.
//
// Manifest shape follows ~/workspace/storocia-sources/SPEC.md v1:
//   { formatVersion:1, source:{name,icon,description,website,theme}, apps:[...] }
// Icon is REQUIRED (https) for the repo and every app; every app needs at
// least one of downloads.deb / downloads.ipa (both optional, https only).
// The APT Packages file is generated ONLY for debs with a real size AND
// sha256 on record. Hashes are never invented, copied, or zero-filled.

export const APEX_HOST = "storocia.us.ci";
export const MAX_REPOS_PER_USER = 3;
export const MAX_APPS_PER_REPO = 100;
export const COOKIE_NAME = "storocia_session"; // same cookie as account.js

// Subdomain labels that must never be handed to an account: site plumbing,
// mail/DNS conventions, and names that would let a repo impersonate Storocia.
export const RESERVED_SLUGS = new Set([
  "www", "api", "account", "accounts", "packages", "publish", "admin",
  "storocia", "mail", "ftp", "smtp", "imap", "pop", "pop3", "webmail",
  "ns", "ns1", "ns2", "ns3", "ns4", "dns", "mx", "cdn", "static", "assets",
  "app", "apps", "store", "shop", "support", "help", "about", "blog",
  "dev", "staging", "test", "beta", "preview", "login", "signup", "register",
  "auth", "oauth", "security", "abuse", "postmaster", "hostmaster",
  "webmaster", "root", "system", "official", "koko", "r", "repo", "repos",
  "source", "sources", "cydia", "zebra", "sileo", "melder", "legacy",
  "_dmarc", "_storocia",
]);

const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{1,28}[a-z0-9])?$/; // 3-30 via length check too
const BUNDLE_RE = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z.+~:-]{0,31}$/;
const MIN_OS_RE = /^\d{1,2}(\.\d{1,2}){0,2}$/;
const COLOR_RE = /^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const CONTROL_RE = /[\u0000-\u001f\u007f]/;
const ARCH_ALIASES = {
  armv7: "armv7", arm64: "arm64", arm64e: "arm64e", universal: "universal",
  "iphoneos-arm": "armv7", "iphoneos-arm64": "arm64",
};
export const DEFAULT_THEME = { primary: "#6750A4", background: "#FEF7FF", accent: "#7D5260" };

// ---------- small utilities ----------
export const esc = (v) =>
  String(v ?? "")
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
// One-line, control-free text for APT stanza fields (prevents stanza injection
// via a crafted name/description containing newlines + fake fields).
export const aptLine = (v) =>
  String(v ?? "").replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim();

function cleanText(raw, max) {
  const s = String(raw ?? "").trim().replace(/\s+/g, " ");
  return s.length <= max && !CONTROL_RE.test(s) ? s : null;
}
function cleanLongText(raw, max) {
  // Descriptions may keep single newlines; other controls are rejected.
  const s = String(raw ?? "").trim();
  if (s.length > max) return null;
  if (/[\u0000-\u0008\u000b-\u001f\u007f]/.test(s)) return null;
  return s;
}

// https URL or null. No credentials in the URL, no whitespace, sane length.
export function validateHttpsUrl(raw) {
  const s = String(raw ?? "").trim();
  if (!s || s.length > 2048 || /\s/.test(s)) return null;
  let u;
  try { u = new URL(s); } catch { return null; }
  if (u.protocol !== "https:") return null;
  if (u.username || u.password) return null;
  if (!u.hostname.includes(".") && u.hostname !== "localhost") return null;
  return u.toString();
}

// ---------- slug ----------
export function normalizeSlug(raw) {
  return String(raw ?? "").trim().toLowerCase();
}
// Returns {slug} or {error}.
export function validateSlug(raw) {
  const slug = normalizeSlug(raw);
  if (slug.length < 3 || slug.length > 30)
    return { error: "Name must be 3–30 characters." };
  if (!/^[a-z0-9-]+$/.test(slug) || slug.startsWith("-") || slug.endsWith("-") || !SLUG_RE.test(slug))
    return { error: "Name can only use lowercase letters, numbers and hyphens, and must not start or end with a hyphen." };
  if (RESERVED_SLUGS.has(slug))
    return { error: "That name is reserved. Please pick another." };
  return { slug };
}

// ---------- repo / app input validation ----------
// Each returns {value:{...snake_case columns...}} or {error:"..."}.
export function validateRepoInput(body, { requireSlug = true } = {}) {
  const out = {};
  if (requireSlug) {
    const s = validateSlug(body.slug);
    if (s.error) return s;
    out.slug = s.slug;
  }
  const name = cleanText(body.name, 60);
  if (!name) return { error: "Repo name is required (max 60 characters)." };
  out.name = name;
  if (!String(body.icon ?? body.iconUrl ?? "").trim())
    return { error: "A repo icon is required. Paste an https:// link to a real icon image." };
  const icon = validateHttpsUrl(body.icon ?? body.iconUrl);
  if (!icon) return { error: "Repo icon must be an https:// URL." };
  out.icon_url = icon;
  const description = cleanLongText(body.description ?? "", 280);
  if (description === null) return { error: "Description must be 280 characters or less." };
  out.description = description;
  const websiteRaw = String(body.website ?? "").trim();
  if (websiteRaw) {
    const website = validateHttpsUrl(websiteRaw);
    if (!website) return { error: "Website must be an https:// URL." };
    out.website = website;
  } else out.website = "";
  const theme = (body.theme && typeof body.theme === "object") ? body.theme : {};
  for (const [key, col] of [["primary", "theme_primary"], ["background", "theme_background"], ["accent", "theme_accent"]]) {
    const raw = String(theme[key] ?? body[col] ?? "").trim();
    if (raw && !COLOR_RE.test(raw))
      return { error: `Theme ${key} must be a colour like #6750A4.` };
    out[col] = raw;
  }
  return { value: out };
}

function validateDownload(raw, kind) {
  // Accepts "https://..." or {url, size, sha256}; also flat debUrl/debSize/...
  if (raw === undefined || raw === null || raw === "") return { value: null };
  const obj = typeof raw === "object" ? raw : { url: raw };
  const url = validateHttpsUrl(obj.url);
  if (!url) return { error: `${kind} download must be an https:// URL to the file itself.` };
  let size = null;
  if (obj.size !== undefined && obj.size !== null && obj.size !== "") {
    size = Number(obj.size);
    if (!Number.isInteger(size) || size <= 0 || size > 2_147_483_647)
      return { error: `${kind} size must be a positive whole number of bytes.` };
  }
  let sha256 = "";
  if (obj.sha256 !== undefined && obj.sha256 !== null && String(obj.sha256).trim() !== "") {
    sha256 = String(obj.sha256).trim().toLowerCase();
    if (!SHA256_RE.test(sha256))
      return { error: `${kind} sha256 must be 64 lowercase hex characters (the real file hash).` };
  }
  return { value: { url, size, sha256 } };
}

function validateIdList(raw, label) {
  if (raw === undefined || raw === null || raw === "") return { value: [] };
  const arr = Array.isArray(raw) ? raw : String(raw).split(",");
  const out = [];
  for (const item of arr) {
    const s = String(item).trim().toLowerCase();
    if (!s) continue;
    if (!/^[a-z0-9][a-z0-9+.-]*$/.test(s) || s.length > 128)
      return { error: `${label} entries must be package ids like mobilesubstrate.` };
    if (!out.includes(s)) out.push(s);
  }
  if (out.length > 20) return { error: `${label} can list at most 20 packages.` };
  return { value: out };
}

export function validateAppInput(body) {
  const out = {};
  const name = cleanText(body.name, 60);
  if (!name) return { error: "App name is required (max 60 characters)." };
  out.name = name;
  const bundle = String(body.bundle ?? "").trim().toLowerCase();
  if (!BUNDLE_RE.test(bundle) || bundle.length > 128)
    return { error: "Bundle id must look like com.you.app." };
  out.bundle = bundle;
  const version = String(body.version ?? "").trim();
  if (!VERSION_RE.test(version)) return { error: "Version is required, e.g. 1.0 or 1.0.6-935." };
  out.version = version;
  const minOS = String(body.minOS ?? body.min_os ?? "").trim();
  if (!MIN_OS_RE.test(minOS)) return { error: "Minimum iOS is required, e.g. 9 or 9.3.5." };
  out.min_os = minOS;
  const arch = ARCH_ALIASES[String(body.arch ?? "").trim().toLowerCase()];
  if (!arch) return { error: "Architecture must be armv7, arm64, arm64e or universal." };
  out.arch = arch;
  const category = cleanText(body.category, 40);
  if (!category) return { error: "Category is required (e.g. Tweaks, Apps, Games)." };
  out.category = category;
  const description = cleanLongText(body.description ?? "", 500);
  if (!description) return { error: "Description is required (max 500 characters)." };
  out.description = description;
  if (!String(body.icon ?? body.iconUrl ?? "").trim())
    return { error: "An app icon is required. Paste an https:// link to the real app icon." };
  const icon = validateHttpsUrl(body.icon ?? body.iconUrl);
  if (!icon) return { error: "App icon must be an https:// URL." };
  out.icon_url = icon;

  const downloads = (body.downloads && typeof body.downloads === "object") ? body.downloads : {};
  const deb = validateDownload(
    downloads.deb ?? (body.debUrl ? { url: body.debUrl, size: body.debSize, sha256: body.debSha256 } : undefined), "deb");
  if (deb.error) return deb;
  const ipa = validateDownload(
    downloads.ipa ?? (body.ipaUrl ? { url: body.ipaUrl, size: body.ipaSize, sha256: body.ipaSha256 } : undefined), "ipa");
  if (ipa.error) return ipa;
  if (!deb.value && !ipa.value)
    return { error: "Add at least one download: a .deb link, an .ipa link, or both." };
  out.deb_url = deb.value?.url ?? "";
  out.deb_size = deb.value?.size ?? null;
  out.deb_sha256 = deb.value?.sha256 ?? "";
  out.ipa_url = ipa.value?.url ?? "";
  out.ipa_size = ipa.value?.size ?? null;
  out.ipa_sha256 = ipa.value?.sha256 ?? "";

  const author = cleanText(body.author ?? "", 80);
  if (author === null) return { error: "Author must be 80 characters or less." };
  out.author = author;
  const maintainer = cleanText(body.maintainer ?? "", 120);
  if (maintainer === null) return { error: "Maintainer must be 120 characters or less." };
  out.maintainer = maintainer;
  const status = cleanText(body.status ?? "", 60);
  if (status === null) return { error: "Status must be 60 characters or less." };
  out.status = status;
  const depends = validateIdList(body.depends, "Depends");
  if (depends.error) return depends;
  out.depends_json = JSON.stringify(depends.value);
  const conflicts = validateIdList(body.conflicts, "Conflicts");
  if (conflicts.error) return conflicts;
  out.conflicts_json = JSON.stringify(conflicts.value);
  return { value: out };
}

// ---------- row -> public shapes ----------
const parseList = (s) => { try { const v = JSON.parse(s || "[]"); return Array.isArray(v) ? v : []; } catch { return []; } };

export function repoUrls(slug) {
  return {
    url: `https://${slug}.${APEX_HOST}/`,
    fallbackUrl: `https://${APEX_HOST}/r/${slug}/`,
    manifestUrl: `https://${slug}.${APEX_HOST}/storocia.json`,
  };
}
export function publicApp(a) {
  const downloads = {};
  if (a.deb_url) downloads.deb = a.deb_sha256 || a.deb_size
    ? { url: a.deb_url, ...(a.deb_size ? { size: a.deb_size } : {}), ...(a.deb_sha256 ? { sha256: a.deb_sha256 } : {}) }
    : a.deb_url;
  if (a.ipa_url) downloads.ipa = a.ipa_sha256 || a.ipa_size
    ? { url: a.ipa_url, ...(a.ipa_size ? { size: a.ipa_size } : {}), ...(a.ipa_sha256 ? { sha256: a.ipa_sha256 } : {}) }
    : a.ipa_url;
  return {
    id: a.id, name: a.name, bundle: a.bundle, version: a.version,
    minOS: a.min_os, arch: a.arch, category: a.category,
    description: a.description, icon: a.icon_url, downloads,
    ...(a.author ? { author: a.author } : {}),
    ...(a.maintainer ? { maintainer: a.maintainer } : {}),
    ...(parseList(a.depends_json).length ? { depends: parseList(a.depends_json) } : {}),
    ...(parseList(a.conflicts_json).length ? { conflicts: parseList(a.conflicts_json) } : {}),
    ...(a.status ? { status: a.status } : {}),
    createdAt: a.created_at, updatedAt: a.updated_at,
  };
}
export function publicRepo(r, apps = []) {
  return {
    id: r.id, slug: r.slug, name: r.name, icon: r.icon_url,
    description: r.description || "", website: r.website || "",
    theme: {
      primary: COLOR_RE.test(r.theme_primary || "") ? r.theme_primary : DEFAULT_THEME.primary,
      background: COLOR_RE.test(r.theme_background || "") ? r.theme_background : DEFAULT_THEME.background,
      accent: COLOR_RE.test(r.theme_accent || "") ? r.theme_accent : DEFAULT_THEME.accent,
    },
    ...repoUrls(r.slug),
    apps: apps.map(publicApp),
    createdAt: r.created_at, updatedAt: r.updated_at,
  };
}

// storocia.json manifest (SPEC v1). Apps are re-checked defensively: a row
// without an icon or any download (should be impossible via the API) is
// skipped, never dressed up with a placeholder.
export function buildManifest(repo, apps) {
  const valid = apps.filter((a) => a.icon_url && (a.deb_url || a.ipa_url));
  const pub = publicRepo(repo, valid);
  return {
    formatVersion: 1,
    source: {
      name: pub.name, icon: pub.icon,
      ...(pub.description ? { description: pub.description } : {}),
      ...(pub.website ? { website: pub.website } : {}),
      theme: pub.theme,
    },
    apps: pub.apps.map(({ id, createdAt, updatedAt, ...app }) => app),
  };
}

// ---------- APT Packages / Release ----------
// A deb stanza is emitted ONLY when deb_url + real deb_size + real
// deb_sha256 are all present. Filename is the maker's absolute https URL:
// classic APT expects a path relative to the repo, and support for absolute
// Filename URLs varies by client (Zebra/Sileo generally accept them; old
// Cydia may not). The storocia.json manifest is the reliable path; Packages
// here is best-effort for clients that accept external debs. We never fake
// Size/SHA256 to make a stanza look complete.
export function aptArchitecture(arch) {
  return arch === "arm64" || arch === "arm64e" ? "iphoneos-arm64" : "iphoneos-arm";
}
export function packagesEligible(a) {
  return Boolean(a.deb_url && Number.isInteger(a.deb_size) && a.deb_size > 0 && SHA256_RE.test(a.deb_sha256 || ""));
}
export function buildPackages(repo, apps) {
  const stanzas = [];
  for (const a of apps) {
    if (!packagesEligible(a)) continue;
    const lines = [
      `Package: ${aptLine(a.bundle)}`,
      `Name: ${aptLine(a.name)}`,
      `Version: ${aptLine(a.version)}`,
      `Architecture: ${aptArchitecture(a.arch)}`,
      `Description: ${aptLine(a.description)}`,
      `Maintainer: ${aptLine(a.maintainer || a.author || repo.name)}`,
    ];
    if (a.author) lines.push(`Author: ${aptLine(a.author)}`);
    lines.push(`Section: ${aptLine(a.category)}`);
    const depends = parseList(a.depends_json);
    if (depends.length) lines.push(`Depends: ${depends.map(aptLine).join(", ")}`);
    const conflicts = parseList(a.conflicts_json);
    if (conflicts.length) lines.push(`Conflicts: ${conflicts.map(aptLine).join(", ")}`);
    if (a.icon_url) lines.push(`Icon: ${aptLine(a.icon_url)}`);
    lines.push(
      `Filename: ${aptLine(a.deb_url)}`,
      `Size: ${a.deb_size}`,
      `SHA256: ${a.deb_sha256}`,
    );
    stanzas.push(lines.join("\n"));
  }
  return stanzas.length ? stanzas.join("\n\n") + "\n" : "";
}
export function buildRelease(repo, apps) {
  const archs = new Set(["iphoneos-arm"]);
  for (const a of apps) if (packagesEligible(a)) archs.add(aptArchitecture(a.arch));
  const name = aptLine(repo.name) || repo.slug;
  return [
    `Origin: ${name}`,
    `Label: ${name}`,
    "Suite: stable",
    "Version: 1.0",
    `Codename: ${repo.slug}`,
    `Architectures: ${[...archs].join(" ")}`,
    "Components: main",
    `Description: ${aptLine(repo.description) || `${name} - hosted on Storocia`}`,
    "",
  ].join("\n");
}

// ---------- public repo HTML page ----------
// Every maker-supplied string is escaped; theme colours are regex-validated
// before reaching CSS. No JavaScript, no external assets except maker icons.
export function renderRepoPage(repo, apps, baseUrl) {
  const pub = publicRepo(repo, apps.filter((a) => a.icon_url && (a.deb_url || a.ipa_url)));
  const t = pub.theme;
  const cards = pub.apps.map((a) => {
    const dl = [];
    const debUrl = typeof a.downloads.deb === "string" ? a.downloads.deb : a.downloads.deb?.url;
    const ipaUrl = typeof a.downloads.ipa === "string" ? a.downloads.ipa : a.downloads.ipa?.url;
    if (debUrl) dl.push(`<a class="dl" href="${esc(debUrl)}" rel="noopener noreferrer">Download .deb</a>`);
    if (ipaUrl) dl.push(`<a class="dl" href="${esc(ipaUrl)}" rel="noopener noreferrer">Download .ipa</a>`);
    return `<article class="app">
  <img class="app-icon" src="${esc(a.icon)}" alt="" width="64" height="64" loading="lazy">
  <div class="app-body">
    <h2>${esc(a.name)} <span class="ver">${esc(a.version)}</span></h2>
    <p class="meta">${esc(a.category)} · iOS ${esc(a.minOS)}+ · ${esc(a.arch)} · ${esc(a.bundle)}${a.status ? ` · ${esc(a.status)}` : ""}</p>
    <p>${esc(a.description)}</p>
    <p class="dls">${dl.join(" ")}</p>
  </div>
</article>`;
  }).join("\n");
  const empty = pub.apps.length === 0
    ? `<p class="empty">No apps here yet. The maker has not added any packages.</p>` : "";
  const website = pub.website
    ? `<p><a href="${esc(pub.website)}" rel="noopener noreferrer">Maker's website</a></p>` : "";
  const cydia = `cydia://url/https://cydia.saurik.com/api/share#?source=${encodeURIComponent(baseUrl)}`;
  const zebra = `zbra://sources/add/${baseUrl}`;
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(pub.name)} — Storocia Packages</title>
<meta name="description" content="${esc(pub.description || pub.name)}">
<link rel="canonical" href="${esc(pub.url)}">
<link rel="icon" href="${esc(pub.icon)}">
<style>
  :root{--primary:${t.primary};--bg:${t.background};--accent:${t.accent}}
  *{box-sizing:border-box}body{margin:0;font-family:-apple-system,system-ui,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:#1c1b1f;line-height:1.45}
  main{max-width:720px;margin:0 auto;padding:24px 16px 48px}
  header{text-align:center;padding:24px 0 8px}
  .repo-icon{width:96px;height:96px;border-radius:22px;object-fit:cover}
  h1{margin:12px 0 4px;font-size:1.8rem}.desc{color:#444;margin:4px 0}
  .url{word-break:break-all;background:rgba(0,0,0,.06);border-radius:10px;padding:10px 12px;font-family:ui-monospace,monospace;font-size:.9rem}
  .add{display:inline-block;margin:6px 4px;padding:10px 18px;border-radius:999px;background:var(--primary);color:#fff;text-decoration:none;font-weight:600}
  .add.alt{background:var(--accent)}
  .app{display:flex;gap:14px;background:rgba(255,255,255,.75);border:1px solid rgba(0,0,0,.08);border-radius:16px;padding:14px;margin:12px 0;text-align:left}
  .app-icon{width:64px;height:64px;border-radius:14px;object-fit:cover;flex:none}
  .app h2{margin:0;font-size:1.1rem}.ver{color:var(--accent);font-size:.9rem}
  .meta{color:#555;font-size:.85rem;margin:2px 0}.app p{margin:4px 0}
  .dl{display:inline-block;margin:4px 6px 0 0;padding:7px 14px;border-radius:999px;border:2px solid var(--primary);color:var(--primary);text-decoration:none;font-weight:600;font-size:.9rem}
  .empty{text-align:center;color:#555;padding:32px 0}
  footer{text-align:center;color:#666;font-size:.85rem;margin-top:32px}
  a{color:var(--primary)}
</style>
</head>
<body>
<main>
<header>
  <img class="repo-icon" src="${esc(pub.icon)}" alt="" width="96" height="96">
  <h1>${esc(pub.name)}</h1>
  ${pub.description ? `<p class="desc">${esc(pub.description)}</p>` : ""}
  ${website}
  <p class="url">${esc(baseUrl)}</p>
  <p><a class="add" href="${esc(cydia)}">Add to Cydia</a><a class="add alt" href="${esc(zebra)}">Add to Zebra</a></p>
  <p><a href="${esc(baseUrl)}storocia.json">storocia.json</a> · <a href="https://${APEX_HOST}/">Storocia</a></p>
</header>
${cards}
${empty}
<footer>Packages by ${esc(pub.name)}, hosted on Storocia. Downloads link to the maker's own files.</footer>
</main>
</body>
</html>
`;
}
export function renderNotFoundPage(slug) {
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Not found — Storocia</title></head>
<body style="font-family:-apple-system,system-ui,sans-serif;text-align:center;padding:48px 16px">
<h1>No packages here</h1>
<p>There is no Storocia repo called <strong>${esc(slug)}</strong>.</p>
<p><a href="https://${APEX_HOST}/">Go to Storocia</a></p>
</body></html>
`;
}

// ---------- origin / CSRF guard (mirrors account.js) ----------
// Mutations are only accepted from the apex/www/Pages/localhost origins.
// Repo subdomains are deliberately NOT allowed: the session cookie is
// host-only (no Domain attribute), so it is never sent to a subdomain, and
// a maker's repo page must not be able to drive account mutations.
export function isAllowedHost(hostname) {
  const h = String(hostname || "").toLowerCase();
  return (
    h === APEX_HOST || h === `www.${APEX_HOST}` ||
    h === "storocia.pages.dev" || h.endsWith(".storocia.pages.dev") ||
    h === "localhost" || h === "127.0.0.1"
  );
}
export function originOk(request) {
  const raw = request.headers.get("origin") || request.headers.get("referer") || "";
  if (!raw) return false;
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" && u.hostname !== "localhost" && u.hostname !== "127.0.0.1")
      return false;
    return isAllowedHost(u.hostname);
  } catch { return false; }
}
export const mutationGuard = (request) =>
  request.headers.get("x-storocia-request") === "1" && originOk(request);

// ---------- session auth (mirrors account.js) ----------
const enc = new TextEncoder();
const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
export async function sha256Hex(text) {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text))));
}
export function parseCookies(request) {
  const out = {};
  for (const part of String(request.headers.get("cookie") || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
// Returns {id, email, display_name} or null. Expired sessions are deleted.
export async function currentUser(request, env) {
  const token = parseCookies(request)[COOKIE_NAME];
  if (!token || token.length > 128) return null;
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(
    `SELECT u.id, u.email, u.display_name, s.expires_at
       FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ?`,
  ).bind(tokenHash).first();
  if (!row) return null;
  if (new Date(row.expires_at) <= new Date()) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
    return null;
  }
  return { id: row.id, email: row.email, display_name: row.display_name };
}

// ---------- D1 lookups shared by API + middleware ----------
export async function getRepoBySlug(env, slug) {
  return env.DB.prepare("SELECT * FROM repos WHERE slug = ?").bind(slug).first();
}
export async function getRepoApps(env, repoId) {
  const { results } = await env.DB.prepare(
    "SELECT * FROM repo_apps WHERE repo_id = ? ORDER BY created_at ASC, name ASC",
  ).bind(repoId).all();
  return results || [];
}

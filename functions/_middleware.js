// Public repo routing for Storocia subdomain repos.
//
//   https://<slug>.storocia.us.ci/               repo page (HTML)
//   https://<slug>.storocia.us.ci/storocia.json  manifest (CORS *)
//   https://<slug>.storocia.us.ci/Packages[.gz]  APT index (debs with real
//                                                size+sha256 only; may be empty)
//   https://<slug>.storocia.us.ci/Release        APT release file
//   https://<slug>.storocia.us.ci/CydiaIcon.png  302 -> maker's icon URL
//   https://<slug>.storocia.us.ci/icon.png       302 -> maker's icon URL
//
// Fallback that works TODAY, before any wildcard DNS exists (same files):
//   https://storocia.us.ci/r/<slug>/[/storocia.json|/Packages|/Release|...]
//
// Apex / www / storocia.pages.dev (+ previews) / localhost pass through to
// the normal site except for /r/<slug> above. Unknown or reserved
// subdomains get a plain 404 (they must never fall through to the store).
// Public repo files are GET/HEAD only.
//
// HONEST CAVEATS (see REPOS.md): this only ever sees a subdomain request if
// (1) wildcard DNS *.storocia.us.ci points at something that forwards the
// original Host header, and (2) that something can serve a valid TLS cert
// for *.storocia.us.ci and the Pages project accepts the hostname.
// Cloudflare Pages custom domains are per-hostname and do NOT support
// wildcard subdomains, and storocia.us.ci is not a Cloudflare zone (DNS is
// at int.yt, apex/www reach Pages through their reverse proxy). So the
// subdomain form needs either moving the zone to Cloudflare + a Worker
// route (Workers DO support *.storocia.us.ci routes), or int.yt wildcard
// proxying that preserves Host. Until then /r/<slug>/ is the live form.
import {
  APEX_HOST, RESERVED_SLUGS, buildManifest, buildPackages, buildRelease,
  renderRepoPage, renderNotFoundPage, getRepoBySlug, getRepoApps,
} from "./_lib/repos.js";

const APEX_HOSTS = new Set([APEX_HOST, `www.${APEX_HOST}`, "storocia.pages.dev", "localhost", "127.0.0.1"]);
const isApexHost = (h) => APEX_HOSTS.has(h) || h.endsWith(".storocia.pages.dev");
const SUBDOMAIN_RE = /^([a-z0-9-]+)\.storocia\.us\.ci$/;
const FALLBACK_RE = /^\/r\/([a-z0-9-]+)(\/.*)?$/i;

const PUBLIC_HEADERS = {
  "access-control-allow-origin": "*",
  "cache-control": "public, max-age=300",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
};

async function gzipText(text) {
  if (typeof CompressionStream === "undefined") return null;
  const stream = new Blob([text]).stream().pipeThrough(new CompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

// Serve one public repo file. `path` is the part after the repo root:
// "" | "/" | "/index.html" | "/storocia.json" | "/Packages" | ...
async function serveRepo(request, env, slug, path, baseUrl) {
  if (request.method !== "GET" && request.method !== "HEAD")
    return new Response("Method not allowed.\n", {
      status: 405, headers: { ...PUBLIC_HEADERS, allow: "GET, HEAD", "content-type": "text/plain; charset=utf-8" },
    });
  if (!env.DB)
    return new Response("Repos are not configured yet.\n", {
      status: 503, headers: { ...PUBLIC_HEADERS, "content-type": "text/plain; charset=utf-8" },
    });
  const repo = RESERVED_SLUGS.has(slug) ? null : await getRepoBySlug(env, slug);
  if (!repo)
    return finish(request, new Response(renderNotFoundPage(slug), {
      status: 404,
      headers: { ...PUBLIC_HEADERS, "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=60" },
    }));
  const apps = await getRepoApps(env, repo.id);
  const p = path === "" ? "/" : path;
  let response;
  if (p === "/" || p === "/index.html") {
    response = new Response(renderRepoPage(repo, apps, baseUrl), {
      headers: {
        ...PUBLIC_HEADERS, "content-type": "text/html; charset=utf-8",
        "content-security-policy": "default-src 'none'; img-src https:; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
        "x-frame-options": "DENY",
      },
    });
  } else if (p === "/storocia.json") {
    response = new Response(JSON.stringify(buildManifest(repo, apps), null, 2) + "\n", {
      headers: { ...PUBLIC_HEADERS, "content-type": "application/json; charset=utf-8" },
    });
  } else if (p === "/Packages") {
    response = new Response(buildPackages(repo, apps), {
      headers: { ...PUBLIC_HEADERS, "content-type": "text/plain; charset=utf-8" },
    });
  } else if (p === "/Packages.gz") {
    const gz = await gzipText(buildPackages(repo, apps));
    if (!gz) return finish(request, new Response("Not found.\n", {
      status: 404, headers: { ...PUBLIC_HEADERS, "content-type": "text/plain; charset=utf-8" },
    }));
    response = new Response(gz, {
      headers: { ...PUBLIC_HEADERS, "content-type": "application/gzip" },
    });
  } else if (p === "/Release") {
    response = new Response(buildRelease(repo, apps), {
      headers: { ...PUBLIC_HEADERS, "content-type": "text/plain; charset=utf-8" },
    });
  } else if (p === "/CydiaIcon.png" || p === "/icon.png") {
    // Redirect to the maker's real icon (we store no image bytes). Clients
    // that refuse redirects or non-PNG icons simply show no icon.
    response = new Response(null, {
      status: 302, headers: { ...PUBLIC_HEADERS, location: repo.icon_url },
    });
  } else {
    response = new Response(renderNotFoundPage(slug), {
      status: 404,
      headers: { ...PUBLIC_HEADERS, "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=60" },
    });
  }
  return finish(request, response);
}

// HEAD: same status/headers, no body.
async function finish(request, response) {
  if (request.method !== "HEAD") return response;
  const headers = new Headers(response.headers);
  if (!headers.has("content-length")) {
    const buf = await response.clone().arrayBuffer();
    headers.set("content-length", String(buf.byteLength));
  }
  return new Response(null, { status: response.status, headers });
}

export async function onRequest(context) {
  const { request, env, next } = context;
  let url;
  try { url = new URL(request.url); } catch { return next(); }
  const host = url.hostname.toLowerCase();

  if (isApexHost(host)) {
    const m = FALLBACK_RE.exec(url.pathname);
    if (!m) return next();
    const slug = m[1].toLowerCase();
    const path = m[2] || "/";
    // Base URL shown on the page is the fallback URL actually being used;
    // the canonical link still points at the subdomain form.
    const baseUrl = `https://${APEX_HOST}/r/${slug}/`;
    return serveRepo(request, env, slug, path, baseUrl);
  }

  const sub = SUBDOMAIN_RE.exec(host);
  if (sub) {
    const slug = sub[1].toLowerCase();
    return serveRepo(request, env, slug, url.pathname, `https://${slug}.${APEX_HOST}/`);
  }

  // Any other Host reaching this Pages project: not ours to serve as a repo.
  return next();
}

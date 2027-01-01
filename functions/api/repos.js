// /api/repos — authenticated maker API for subdomain repos
// (name.storocia.us.ci). Local build; not deployed yet.
//
//   GET  /api/repos                          -> {ok, repos:[repo+apps]} (mine)
//   GET  /api/repos?action=check&slug=name   -> {ok, slug, available, mine?, error?}
//   POST /api/repos {action:"create-repo", slug, name, icon, description?,
//                    website?, theme?{primary,background,accent}}
//   POST /api/repos {action:"update-repo", repoId|slug, name, icon, ...}
//                    (slug is immutable; a different slug is rejected)
//   POST /api/repos {action:"delete-repo", repoId|slug}
//   POST /api/repos {action:"add-app", repoId|slug, name, bundle, version,
//                    minOS, arch, category, description, icon,
//                    downloads:{deb?,ipa?} | debUrl/ipaUrl (+size/sha256),
//                    author?, maintainer?, depends?, conflicts?, status?}
//   POST /api/repos {action:"update-app", appId, ...same app fields}
//   POST /api/repos {action:"delete-app", appId}
//
// Auth: storocia_session cookie (see account.js). Every POST needs header
// x-storocia-request: 1 + an allowed Origin/Referer (apex/www/Pages/
// localhost — never a repo subdomain). Ownership is enforced on every
// mutation; someone else's repo/app reads as 404. Limits: 3 repos per
// account, 100 apps per repo. Icon (https) is required for repo and apps;
// each app needs at least one https deb/ipa download.
import {
  MAX_REPOS_PER_USER, MAX_APPS_PER_REPO,
  validateSlug, validateRepoInput, validateAppInput,
  publicRepo, mutationGuard, originOk, currentUser,
  getRepoBySlug, getRepoApps,
} from "../_lib/repos.js";

const MAX_BODY = 32768;
const SECURITY_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
  "cross-origin-resource-policy": "same-origin",
};
const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: SECURITY_HEADERS });
const fail = (msg, status = 400) => json({ ok: false, error: msg }, status);

async function readJsonBody(request) {
  const ct = String(request.headers.get("content-type") || "").toLowerCase();
  if (!ct.includes("application/json")) return { error: fail("Expected a JSON body.", 415) };
  if (Number(request.headers.get("content-length") || 0) > MAX_BODY)
    return { error: fail("Request too large.", 413) };
  let text;
  try { text = await request.text(); } catch { return { error: fail("Expected a JSON body.") }; }
  if (text.length > MAX_BODY) return { error: fail("Request too large.", 413) };
  try {
    const body = JSON.parse(text);
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("shape");
    return { body };
  } catch { return { error: fail("Expected a JSON body.") }; }
}

async function myRepos(env, userId) {
  const { results } = await env.DB.prepare(
    "SELECT * FROM repos WHERE user_id = ? ORDER BY created_at ASC",
  ).bind(userId).all();
  const out = [];
  for (const repo of results || []) out.push(publicRepo(repo, await getRepoApps(env, repo.id)));
  return out;
}

// Resolve a repo the caller owns, by repoId or slug. Null = not found OR
// not theirs (deliberately indistinguishable).
async function ownedRepo(env, userId, body) {
  let repo = null;
  if (body.repoId) {
    repo = await env.DB.prepare("SELECT * FROM repos WHERE id = ?").bind(String(body.repoId)).first();
  } else if (body.slug) {
    repo = await getRepoBySlug(env, String(body.slug).trim().toLowerCase());
  }
  if (!repo || repo.user_id !== userId) return null;
  return repo;
}
async function ownedApp(env, userId, appId) {
  const app = await env.DB.prepare("SELECT * FROM repo_apps WHERE id = ?")
    .bind(String(appId || "")).first();
  if (!app) return null;
  const repo = await env.DB.prepare("SELECT * FROM repos WHERE id = ?").bind(app.repo_id).first();
  if (!repo || repo.user_id !== userId) return null;
  return { app, repo };
}
const isUniqueError = (e) => /unique|constraint/i.test(String(e?.message || e));

async function createRepo(env, user, body) {
  const v = validateRepoInput(body);
  if (v.error) return fail(v.error);
  const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM repos WHERE user_id = ?")
    .bind(user.id).first();
  if (count && count.n >= MAX_REPOS_PER_USER)
    return fail(`You can have at most ${MAX_REPOS_PER_USER} repos. Delete one first.`, 409);
  const taken = await getRepoBySlug(env, v.value.slug);
  if (taken) return fail("That name is already taken. Please pick another.", 409);
  const now = new Date().toISOString();
  const id = crypto.randomUUID();
  try {
    await env.DB.prepare(
      `INSERT INTO repos (id, user_id, slug, name, icon_url, description, website,
                          theme_primary, theme_background, theme_accent, created_at, updated_at)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
    ).bind(id, user.id, v.value.slug, v.value.name, v.value.icon_url, v.value.description,
      v.value.website, v.value.theme_primary, v.value.theme_background, v.value.theme_accent,
      now, now).run();
  } catch (e) {
    if (isUniqueError(e)) return fail("That name is already taken. Please pick another.", 409);
    throw e;
  }
  const repo = await env.DB.prepare("SELECT * FROM repos WHERE id = ?").bind(id).first();
  return json({ ok: true, repo: publicRepo(repo, []) }, 201);
}

async function updateRepo(env, user, body) {
  const repo = await ownedRepo(env, user.id, body);
  if (!repo) return fail("Repo not found.", 404);
  if (body.slug !== undefined && String(body.slug).trim().toLowerCase() !== repo.slug)
    return fail("Your repo name (subdomain) cannot be changed. Delete the repo and create a new one to use a different name.");
  const v = validateRepoInput(body, { requireSlug: false });
  if (v.error) return fail(v.error);
  const now = new Date().toISOString();
  await env.DB.prepare(
    `UPDATE repos SET name = ?, icon_url = ?, description = ?, website = ?,
                      theme_primary = ?, theme_background = ?, theme_accent = ?, updated_at = ?
      WHERE id = ?`,
  ).bind(v.value.name, v.value.icon_url, v.value.description, v.value.website,
    v.value.theme_primary, v.value.theme_background, v.value.theme_accent, now, repo.id).run();
  const fresh = await env.DB.prepare("SELECT * FROM repos WHERE id = ?").bind(repo.id).first();
  return json({ ok: true, repo: publicRepo(fresh, await getRepoApps(env, repo.id)) });
}

async function deleteRepo(env, user, body) {
  const repo = await ownedRepo(env, user.id, body);
  if (!repo) return fail("Repo not found.", 404);
  // Explicit child delete first (FK cascade depends on PRAGMA foreign_keys).
  await env.DB.batch([
    env.DB.prepare("DELETE FROM repo_apps WHERE repo_id = ?").bind(repo.id),
    env.DB.prepare("DELETE FROM repos WHERE id = ?").bind(repo.id),
  ]);
  return json({ ok: true, deleted: repo.slug });
}

const APP_COLS = ["name", "bundle", "version", "min_os", "arch", "category", "description",
  "icon_url", "deb_url", "ipa_url", "deb_size", "deb_sha256", "ipa_size", "ipa_sha256",
  "author", "maintainer", "depends_json", "conflicts_json", "status"];

async function addApp(env, user, body) {
  const repo = await ownedRepo(env, user.id, body);
  if (!repo) return fail("Repo not found.", 404);
  const v = validateAppInput(body);
  if (v.error) return fail(v.error);
  const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM repo_apps WHERE repo_id = ?")
    .bind(repo.id).first();
  if (count && count.n >= MAX_APPS_PER_REPO)
    return fail(`A repo can have at most ${MAX_APPS_PER_REPO} apps.`, 409);
  const dupe = await env.DB.prepare("SELECT id FROM repo_apps WHERE repo_id = ? AND bundle = ?")
    .bind(repo.id, v.value.bundle).first();
  if (dupe) return fail("That bundle id is already in this repo. Edit the existing app to bump its version.", 409);
  const now = new Date().toISOString();
  const id = crypto.randomUUID();
  try {
    await env.DB.prepare(
      `INSERT INTO repo_apps (id, repo_id, ${APP_COLS.join(", ")}, created_at, updated_at)
       VALUES (${["?", "?", ...APP_COLS.map(() => "?"), "?", "?"].join(",")})`,
    ).bind(id, repo.id, ...APP_COLS.map((c) => v.value[c]), now, now).run();
  } catch (e) {
    if (isUniqueError(e)) return fail("That bundle id is already in this repo.", 409);
    throw e;
  }
  await env.DB.prepare("UPDATE repos SET updated_at = ? WHERE id = ?").bind(now, repo.id).run();
  const fresh = await env.DB.prepare("SELECT * FROM repos WHERE id = ?").bind(repo.id).first();
  return json({ ok: true, repo: publicRepo(fresh, await getRepoApps(env, repo.id)) }, 201);
}

async function updateApp(env, user, body) {
  const found = await ownedApp(env, user.id, body.appId);
  if (!found) return fail("App not found.", 404);
  const v = validateAppInput(body);
  if (v.error) return fail(v.error);
  if (v.value.bundle !== found.app.bundle) {
    const dupe = await env.DB.prepare("SELECT id FROM repo_apps WHERE repo_id = ? AND bundle = ?")
      .bind(found.repo.id, v.value.bundle).first();
    if (dupe) return fail("That bundle id is already in this repo.", 409);
  }
  const now = new Date().toISOString();
  try {
    await env.DB.prepare(
      `UPDATE repo_apps SET ${APP_COLS.map((c) => `${c} = ?`).join(", ")}, updated_at = ? WHERE id = ?`,
    ).bind(...APP_COLS.map((c) => v.value[c]), now, found.app.id).run();
  } catch (e) {
    if (isUniqueError(e)) return fail("That bundle id is already in this repo.", 409);
    throw e;
  }
  await env.DB.prepare("UPDATE repos SET updated_at = ? WHERE id = ?").bind(now, found.repo.id).run();
  const fresh = await env.DB.prepare("SELECT * FROM repos WHERE id = ?").bind(found.repo.id).first();
  return json({ ok: true, repo: publicRepo(fresh, await getRepoApps(env, found.repo.id)) });
}

async function deleteApp(env, user, body) {
  const found = await ownedApp(env, user.id, body.appId);
  if (!found) return fail("App not found.", 404);
  await env.DB.prepare("DELETE FROM repo_apps WHERE id = ?").bind(found.app.id).run();
  const now = new Date().toISOString();
  await env.DB.prepare("UPDATE repos SET updated_at = ? WHERE id = ?").bind(now, found.repo.id).run();
  const fresh = await env.DB.prepare("SELECT * FROM repos WHERE id = ?").bind(found.repo.id).first();
  return json({ ok: true, repo: publicRepo(fresh, await getRepoApps(env, found.repo.id)) });
}

export async function onRequest({ request, env }) {
  try {
    if (!env.DB) return fail("Repos are not configured yet.", 503);
    if (request.method === "GET") {
      if ((request.headers.get("origin") || request.headers.get("referer")) && !originOk(request))
        return fail("Not signed in.", 401);
      const user = await currentUser(request, env);
      if (!user) return fail("Not signed in.", 401);
      const url = new URL(request.url);
      if (url.searchParams.get("action") === "check") {
        const s = validateSlug(url.searchParams.get("slug") || "");
        if (s.error) return json({ ok: true, slug: String(url.searchParams.get("slug") || "").trim().toLowerCase(), available: false, error: s.error });
        const taken = await getRepoBySlug(env, s.slug);
        return json({
          ok: true, slug: s.slug,
          available: !taken,
          ...(taken ? { mine: taken.user_id === user.id } : {}),
        });
      }
      return json({ ok: true, repos: await myRepos(env, user.id) });
    }
    if (request.method !== "POST")
      return json({ ok: false, error: "Method not allowed." }, 405);
    if (!mutationGuard(request)) return fail("Request not allowed.", 403);
    const user = await currentUser(request, env);
    if (!user) return fail("Not signed in.", 401);
    const { body, error } = await readJsonBody(request);
    if (error) return error;
    switch (String(body.action || "")) {
      case "create-repo": return await createRepo(env, user, body);
      case "update-repo": return await updateRepo(env, user, body);
      case "delete-repo": return await deleteRepo(env, user, body);
      case "add-app": return await addApp(env, user, body);
      case "update-app": return await updateApp(env, user, body);
      case "delete-app": return await deleteApp(env, user, body);
      default: return fail("Unknown action.");
    }
  } catch {
    return fail("Something went wrong. Try again.", 500);
  }
}

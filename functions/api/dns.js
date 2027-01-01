// /api/dns — connect a domain to Storocia + manage your own DNS zone data.
//
// Honest scope: Cloudflare Pages cannot be a registrar, a DNS host, or an
// authoritative nameserver (it cannot listen on UDP/TCP 53). What this API
// really does:
//   1. Connect wizard: claim a domain, prove ownership with a TXT record
//      (_storocia.<domain> = storocia-verify=<token>), and check via
//      Cloudflare DNS-over-HTTPS whether the domain CNAMEs to
//      storocia.pages.dev. "dns-ready" means those records are correct in
//      public DNS — the site only actually serves on that domain once the
//      domain is also attached to the Pages project (custom domain) or
//      proxied (e.g. int.yt), which only the project owner can do.
//   2. Zone manager: zones (= connected_domains rows) + records CRUD
//      (A AAAA CNAME MX TXT NS SRV CAA) stored in D1, BIND zone-file
//      export, and a signed feed your own authoritative server can poll.
//
// Routing note: Pages file routing maps this file to /api/dns only, so the
// sub-resources are selected with ?action= (check / records / zonefile /
// feed). The handler also recognises /api/dns/check|zonefile|feed pathnames
// so a future one-line re-export file can mount those URLs unchanged.
//
//   GET  /api/dns                              list my zones (auth)
//   GET  /api/dns?action=check&domain=x        public read-only DNS checker
//   GET  /api/dns?action=records&domain=x      list records in my zone (auth)
//   GET  /api/dns?action=zonefile&domain=x     BIND zone file download (auth)
//   GET  /api/dns?action=feed                  all verified zones+records,
//                                              header x-storocia-dns-key must
//                                              match env DNS_FEED_KEY (503 if
//                                              unset; no key exists in code)
//   POST /api/dns {action:"add"|"zone-create", domain}
//   POST /api/dns {action:"verify", domain}
//   POST /api/dns {action:"remove"|"zone-delete", domain}
//   POST /api/dns {action:"record-add", domain, record:{name,type,value,ttl,
//                                              priority,weight,port,caaFlags,caaTag}}
//   POST /api/dns {action:"record-update", domain, recordId, record:{...}}
//   POST /api/dns {action:"record-delete", domain, recordId}
//   POST /api/dns {action:"record-list", domain}
//
// POST mutations need header x-storocia-request: 1 + allowed Origin/Referer
// (same CSRF defence as /api/account) and a valid session cookie.
const MAX_BODY = 16384;
const MAX_ZONES_PER_USER = 10;
const MAX_RECORDS_PER_ZONE = 100;
const CNAME_TARGET = "storocia.pages.dev";
const RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA"];
const DOH_URL = "https://cloudflare-dns.com/dns-query"; // fixed host: no SSRF surface

const SECURITY_HEADERS = {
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
    headers: { ...SECURITY_HEADERS, "content-type": "application/json; charset=utf-8", ...extraHeaders },
  });
}
const fail = (msg, status = 400, extraHeaders) =>
  json({ ok: false, error: msg }, status, extraHeaders);

// ---------- small helpers (duplicated from account.js: no shared module) ----------
const enc = new TextEncoder();
function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
async function sha256Bytes(text) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}
async function sha256Hex(text) {
  return hex(await sha256Bytes(text));
}
function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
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
const mutationGuard = (request) =>
  request.headers.get("x-storocia-request") === "1" && originOk(request);
function parseCookies(request) {
  const out = {};
  for (const part of String(request.headers.get("cookie") || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
async function currentUser(request, env) {
  const token = parseCookies(request)["storocia_session"];
  if (!token || token.length > 128) return null;
  const row = await env.DB.prepare(
    `SELECT u.id, u.email, u.display_name, s.expires_at
       FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ?`,
  )
    .bind(await sha256Hex(token))
    .first();
  if (!row || new Date(row.expires_at) <= new Date()) return null;
  return row;
}

// ---------- domain / record validation ----------
const LABEL = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/;
// ASCII / punycode (xn--) labels only: users paste the IDNA form. This is
// "IDNA-ish" on purpose — full UTS-46 processing is out of scope and a
// non-ASCII name is rejected with a clear message rather than mangled.
function validateDomain(raw) {
  if (typeof raw !== "string") return null;
  let domain = raw.trim().toLowerCase();
  if (domain.endsWith(".")) domain = domain.slice(0, -1);
  if (!domain || domain.length > 253 || !/^[\x21-\x7e]+$/.test(domain)) return null;
  const labels = domain.split(".");
  if (labels.length < 2) return null;
  for (const label of labels) {
    if (label.length < 1 || label.length > 63 || !LABEL.test(label)) return null;
  }
  const tld = labels[labels.length - 1];
  if (/^[0-9]+$/.test(tld) || tld.length < 2) return null; // rejects IPs / junk TLDs
  if (["local", "internal", "test", "example", "invalid", "onion", "localhost"].includes(tld))
    return null;
  // Storocia's own names can never be claimed as a user zone.
  if (domain === "storocia.us.ci" || domain.endsWith(".storocia.us.ci")) return null;
  if (domain === "pages.dev" || domain.endsWith(".pages.dev")) return null;
  return domain;
}
function validateHostname(raw, { allowRootDot = false } = {}) {
  if (typeof raw !== "string") return null;
  let host = raw.trim().toLowerCase();
  if (allowRootDot && host === ".") return ".";
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (!host || host.length > 253) return null;
  const labels = host.split(".");
  if (labels.length < 2) return null;
  for (const label of labels) {
    if (label.length < 1 || label.length > 63 || !LABEL.test(label)) return null;
  }
  return host;
}
function validIpv4(v) {
  const parts = String(v).split(".");
  return (
    parts.length === 4 &&
    parts.every((p) => /^[0-9]{1,3}$/.test(p) && Number(p) <= 255 && String(Number(p)) === p)
  );
}
function validIpv6(v) {
  const s = String(v).trim().toLowerCase();
  if (!s.includes(":") || /[^0-9a-f:.]/.test(s)) return false;
  if ((s.match(/::/g) || []).length > 1) return false;
  const [left, right] = s.split("::");
  const groups = (part) => (part === "" || part === undefined ? [] : part.split(":"));
  const all = [...groups(left), ...groups(right)];
  let count = all.length;
  for (const g of all) {
    if (g.includes(".")) {
      if (!validIpv4(g)) return false;
      count += 1; // embedded IPv4 occupies two groups
    } else if (!/^[0-9a-f]{1,4}$/.test(g)) return false;
  }
  return s.includes("::") ? count < 8 : count === 8;
}
// Record name relative to the zone: '@', 'www', '_dmarc', '_sip._tcp', '*',
// 'a.b'. A full FQDN inside the zone is normalized to its relative form.
function normalizeRecordName(raw, zoneDomain) {
  let name = String(raw === undefined || raw === null || raw === "" ? "@" : raw)
    .trim()
    .toLowerCase();
  if (name.endsWith(".")) name = name.slice(0, -1);
  if (name === zoneDomain) return "@";
  if (name.endsWith("." + zoneDomain)) name = name.slice(0, -(zoneDomain.length + 1));
  if (name === "@" || name === "*") return name;
  if (!name || name.length > 200) return null;
  for (const label of name.split(".")) {
    if (label === "*") continue;
    if (!/^_?[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(label) || label.length > 63) return null;
  }
  return name;
}
const intIn = (v, min, max, dflt) => {
  if (v === undefined || v === null || v === "") return dflt;
  const n = Number(v);
  return Number.isInteger(n) && n >= min && n <= max ? n : null;
};
// Returns {record} normalized for storage, or {error}.
function validateRecordInput(input, zoneDomain) {
  if (!input || typeof input !== "object") return { error: "Record details are required." };
  const type = String(input.type || "").trim().toUpperCase();
  if (!RECORD_TYPES.includes(type))
    return { error: `Record type must be one of ${RECORD_TYPES.join(", ")}.` };
  const name = normalizeRecordName(input.name, zoneDomain);
  if (!name) return { error: "Record name is invalid (use @, www, _dmarc, ...)." };
  if (name === "_storocia" && type === "TXT")
    return { error: "The _storocia TXT record is managed by Storocia for ownership checks." };
  const ttl = intIn(input.ttl, 60, 86400, 3600);
  if (ttl === null) return { error: "TTL must be 60–86400 seconds." };
  const rec = { name, type, value: "", ttl, priority: 0, weight: 0, port: 0, caaFlags: 0, caaTag: "" };
  const rawValue = typeof input.value === "string" ? input.value.trim() : "";

  if (type === "A") {
    if (!validIpv4(rawValue)) return { error: "A record value must be an IPv4 address." };
    rec.value = rawValue;
  } else if (type === "AAAA") {
    if (!validIpv6(rawValue)) return { error: "AAAA record value must be an IPv6 address." };
    rec.value = rawValue.toLowerCase();
  } else if (type === "CNAME") {
    if (name === "@")
      return {
        error:
          "A CNAME cannot sit at the zone apex (@). Use a www CNAME plus a redirect at your registrar, or an ALIAS/ANAME if your DNS provider offers one.",
      };
    const target = validateHostname(rawValue);
    if (!target) return { error: "CNAME value must be a hostname." };
    const fqdn = name === "@" ? zoneDomain : `${name}.${zoneDomain}`;
    if (target === fqdn) return { error: "CNAME cannot point at itself." };
    rec.value = target;
  } else if (type === "NS") {
    const target = validateHostname(rawValue);
    if (!target) return { error: "NS value must be a nameserver hostname." };
    rec.value = target;
  } else if (type === "MX") {
    const target = validateHostname(rawValue);
    if (!target) return { error: "MX value must be a mail server hostname." };
    const priority = intIn(input.priority, 0, 65535, 10);
    if (priority === null) return { error: "MX priority must be 0–65535." };
    rec.value = target;
    rec.priority = priority;
  } else if (type === "TXT") {
    if (!rawValue || rawValue.length > 512 || /[\u0000-\u001f\u007f]/.test(rawValue))
      return { error: "TXT value must be 1–512 characters with no control characters." };
    rec.value = rawValue;
  } else if (type === "SRV") {
    const target = validateHostname(rawValue, { allowRootDot: true });
    if (!target) return { error: "SRV value must be a target hostname (or . for no service)." };
    const priority = intIn(input.priority, 0, 65535, 0);
    const weight = intIn(input.weight, 0, 65535, 0);
    const port = intIn(input.port, 0, 65535, null);
    if (priority === null || weight === null || port === null)
      return { error: "SRV needs priority, weight and port, each 0–65535." };
    rec.value = target;
    rec.priority = priority;
    rec.weight = weight;
    rec.port = port;
  } else if (type === "CAA") {
    const flags = intIn(input.caaFlags, 0, 255, 0);
    if (flags === null || (flags !== 0 && flags !== 128))
      return { error: "CAA flags must be 0 or 128." };
    const tag = String(input.caaTag || "").trim().toLowerCase();
    if (!["issue", "issuewild", "iodef"].includes(tag))
      return { error: "CAA tag must be issue, issuewild or iodef." };
    if (!rawValue || rawValue.length > 255 || /[\u0000-\u001f\u007f"]/.test(rawValue))
      return { error: "CAA value is invalid." };
    if (tag !== "iodef" && rawValue !== ";" && !validateHostname(rawValue.split(";")[0].trim()))
      return { error: "CAA issue value must be a CA domain (or ; to forbid all)." };
    if (tag === "iodef" && !/^(mailto:|https:\/\/)/i.test(rawValue))
      return { error: "CAA iodef value must start with mailto: or https://." };
    rec.value = rawValue;
    rec.caaFlags = flags;
    rec.caaTag = tag;
  }
  return { record: rec };
}

// ---------- public shapes ----------
const publicRecord = (r) => ({
  id: r.id,
  name: r.name,
  type: r.type,
  value: r.value,
  ttl: r.ttl,
  priority: r.priority,
  weight: r.weight,
  port: r.port,
  caaFlags: r.caa_flags,
  caaTag: r.caa_tag,
  createdAt: r.created_at,
  updatedAt: r.updated_at,
});
function zoneInstructions(zone) {
  return {
    recordsToAdd: [
      {
        type: "TXT",
        name: "_storocia",
        host: `_storocia.${zone.domain}`,
        value: `storocia-verify=${zone.txt_token}`,
        ttl: 3600,
        purpose: "Proves you control this domain.",
      },
      {
        type: "CNAME",
        name: "@",
        host: zone.domain,
        value: CNAME_TARGET,
        ttl: 3600,
        purpose:
          "Points the domain at Storocia. Many DNS providers cannot put a CNAME at the apex: then add this CNAME as www instead and redirect the apex to www at your registrar, or use your provider's ALIAS/ANAME/flattening if it has one.",
      },
    ],
    nameserverNote:
      "Storocia cannot host your DNS or be your nameserver. Keep your current DNS provider (add the records above there), or point your registrar's nameservers at your own authoritative server serving the zone data from Storocia's feed/zone-file export.",
    liveNote:
      "DNS records alone do not make the site answer on your domain: the domain must also be attached to the Storocia Pages project as a custom domain (or proxied). Until then status can reach dns-ready but the domain will not serve the store.",
  };
}
const publicZone = (z, recordCount) => ({
  id: z.id,
  domain: z.domain,
  status: z.status, // pending | verified | dns-ready
  txtRecord: {
    host: `_storocia.${z.domain}`,
    value: `storocia-verify=${z.txt_token}`,
  },
  cnameTarget: CNAME_TARGET,
  recordCount: recordCount === undefined ? undefined : recordCount,
  createdAt: z.created_at,
  updatedAt: z.updated_at,
  verifiedAt: z.verified_at,
  lastCheckedAt: z.last_checked_at,
  instructions: zoneInstructions(z),
});

// ---------- DNS-over-HTTPS checks (fixed host, validated names only) ----------
function parseTxtData(data) {
  const chunks = [...String(data).matchAll(/"([^"]*)"/g)].map((m) => m[1]);
  return chunks.length ? chunks.join("") : String(data).trim();
}
async function dohQuery(name, type) {
  const url = `${DOH_URL}?name=${encodeURIComponent(name)}&type=${type}`;
  const r = await fetch(url, {
    headers: { accept: "application/dns-json" },
    signal: AbortSignal.timeout(5000),
  });
  if (!r.ok) throw new Error("doh");
  const data = await r.json();
  const typeCode = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28 }[type];
  return (Array.isArray(data.Answer) ? data.Answer : [])
    .filter((a) => a.type === typeCode)
    .map((a) => String(a.data));
}
async function checkDomain(domain, expectedTxtValue) {
  const [txtRaw, cnameRaw, a, aaaa] = await Promise.all([
    dohQuery(`_storocia.${domain}`, "TXT"),
    dohQuery(domain, "CNAME"),
    dohQuery(domain, "A"),
    dohQuery(domain, "AAAA"),
  ]);
  const txt = txtRaw.map(parseTxtData);
  const cname = cnameRaw.map((v) => v.trim().toLowerCase().replace(/\.$/, ""));
  const txtVerified = expectedTxtValue ? txt.includes(expectedTxtValue) : null;
  const txtPresent = txt.some((v) => v.startsWith("storocia-verify="));
  const cnameOk = cname.includes(CNAME_TARGET);
  const advice = [];
  if (expectedTxtValue) advice.push(txtVerified ? "TXT_OK" : "TXT_MISSING_OR_WRONG");
  else advice.push(txtPresent ? "TXT_PRESENT" : "TXT_MISSING");
  if (cnameOk) advice.push("CNAME_OK", "CUSTOM_DOMAIN_MUST_BE_ATTACHED_IN_PAGES");
  else if (cname.length) advice.push("CNAME_WRONG_TARGET");
  else advice.push("CNAME_MISSING", "USE_WWW_CNAME_IF_APEX_NOT_ALLOWED");
  if ((a.length || aaaa.length) && !cnameOk) advice.push("APEX_ADDRESS_PRESENT");
  return {
    domain,
    records: { txt, cname, a, aaaa },
    checks: {
      txtVerified,
      txtPresent,
      cnameOk,
      cnameTarget: CNAME_TARGET,
      hasA: a.length > 0,
      hasAAAA: aaaa.length > 0,
    },
    advice,
  };
}

// ---------- zone helpers ----------
async function ownZone(env, userId, domain) {
  return env.DB.prepare("SELECT * FROM connected_domains WHERE user_id = ? AND domain = ?")
    .bind(userId, domain)
    .first();
}
async function bumpZone(env, zoneId) {
  await env.DB.prepare("UPDATE connected_domains SET updated_at = ? WHERE id = ?")
    .bind(new Date().toISOString(), zoneId)
    .run();
}
async function listRecords(env, zoneId) {
  const { results } = await env.DB.prepare(
    "SELECT * FROM dns_records WHERE zone_id = ? ORDER BY name, type, value",
  )
    .bind(zoneId)
    .all();
  return results || [];
}
// CNAME exclusivity: a name with a CNAME can hold nothing else, and a CNAME
// cannot be added where anything else already lives (RFC 1034/2181).
async function cnameConflict(env, zoneId, rec, excludeId) {
  const { results } = await env.DB.prepare(
    "SELECT id, type FROM dns_records WHERE zone_id = ? AND name = ?",
  )
    .bind(zoneId, rec.name)
    .all();
  const others = (results || []).filter((r) => r.id !== excludeId);
  if (!others.length) return false;
  if (rec.type === "CNAME") return true;
  return others.some((r) => r.type === "CNAME");
}
const recordInsert = (env, zoneId, rec, id, now) =>
  env.DB.prepare(
    `INSERT INTO dns_records (id, zone_id, name, type, value, ttl, priority, weight, port,
                              caa_flags, caa_tag, created_at, updated_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
  ).bind(
    id, zoneId, rec.name, rec.type, rec.value, rec.ttl, rec.priority, rec.weight,
    rec.port, rec.caaFlags, rec.caaTag, now, now,
  );

// ---------- actions ----------
async function addZone(env, user, domain) {
  const count = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM connected_domains WHERE user_id = ?",
  )
    .bind(user.id)
    .first();
  if (count && count.n >= MAX_ZONES_PER_USER)
    return fail(`You can connect at most ${MAX_ZONES_PER_USER} domains.`, 409);
  const now = new Date().toISOString();
  const zone = {
    id: crypto.randomUUID(),
    domain,
    status: "pending",
    txt_token: b64url(crypto.getRandomValues(new Uint8Array(24))),
    created_at: now,
    updated_at: now,
    verified_at: null,
    last_checked_at: null,
  };
  try {
    await env.DB.prepare(
      `INSERT INTO connected_domains (id, user_id, domain, status, txt_token, created_at, updated_at)
       VALUES (?,?,?,?,?,?,?)`,
    )
      .bind(zone.id, user.id, domain, zone.status, zone.txt_token, now, now)
      .run();
  } catch {
    // Unique domain across users. Generic wording: do not reveal whether
    // another account holds it, or in what state.
    return fail("That domain cannot be added. Check the spelling or remove it from the account that holds it.", 409);
  }
  return json({ ok: true, zone: publicZone(zone, 0) }, 201);
}

async function verifyZone(env, user, domain) {
  const zone = await ownZone(env, user.id, domain);
  if (!zone) return fail("Domain not found on your account.", 404);
  if (zone.last_checked_at && Date.now() - new Date(zone.last_checked_at) < 5000)
    return fail("Just checked — wait a few seconds before checking again.", 429, {
      "retry-after": "5",
    });
  let result;
  try {
    result = await checkDomain(domain, `storocia-verify=${zone.txt_token}`);
  } catch {
    return fail("DNS lookup failed. Try again in a moment.", 502);
  }
  const now = new Date().toISOString();
  const status = result.checks.txtVerified
    ? result.checks.cnameOk
      ? "dns-ready"
      : "verified"
    : "pending";
  const verifiedAt = result.checks.txtVerified ? zone.verified_at || now : zone.verified_at;
  await env.DB.prepare(
    "UPDATE connected_domains SET status = ?, verified_at = ?, last_checked_at = ?, updated_at = ? WHERE id = ?",
  )
    .bind(status, verifiedAt, now, now, zone.id)
    .run();
  const updated = { ...zone, status, verified_at: verifiedAt, last_checked_at: now, updated_at: now };
  const records = await listRecords(env, zone.id);
  return json({ ok: true, zone: publicZone(updated, records.length), check: result });
}

async function removeZone(env, user, domain) {
  const zone = await ownZone(env, user.id, domain);
  if (!zone) return fail("Domain not found on your account.", 404);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM dns_records WHERE zone_id = ?").bind(zone.id),
    env.DB.prepare("DELETE FROM connected_domains WHERE id = ?").bind(zone.id),
  ]);
  return json({ ok: true });
}

async function recordAdd(env, user, domain, input) {
  const zone = await ownZone(env, user.id, domain);
  if (!zone) return fail("Domain not found on your account.", 404);
  const { record, error } = validateRecordInput(input, domain);
  if (error) return fail(error);
  const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM dns_records WHERE zone_id = ?")
    .bind(zone.id)
    .first();
  if (count && count.n >= MAX_RECORDS_PER_ZONE)
    return fail(`A zone can hold at most ${MAX_RECORDS_PER_ZONE} records.`, 409);
  if (await cnameConflict(env, zone.id, record, null))
    return fail("That name already has a record that conflicts with a CNAME (a CNAME must be alone at its name).", 409);
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  try {
    await recordInsert(env, zone.id, record, id, now).run();
  } catch {
    return fail("That exact record already exists.", 409);
  }
  await bumpZone(env, zone.id);
  return json(
    { ok: true, record: publicRecord({ id, ...record, caa_flags: record.caaFlags, caa_tag: record.caaTag, created_at: now, updated_at: now }) },
    201,
  );
}

async function recordUpdate(env, user, domain, recordId, input) {
  const zone = await ownZone(env, user.id, domain);
  if (!zone) return fail("Domain not found on your account.", 404);
  const existing = await env.DB.prepare("SELECT * FROM dns_records WHERE id = ? AND zone_id = ?")
    .bind(String(recordId || ""), zone.id)
    .first();
  if (!existing) return fail("Record not found.", 404);
  const { record, error } = validateRecordInput(input, domain);
  if (error) return fail(error);
  if (await cnameConflict(env, zone.id, record, existing.id))
    return fail("That name already has a record that conflicts with a CNAME (a CNAME must be alone at its name).", 409);
  const now = new Date().toISOString();
  try {
    await env.DB.prepare(
      `UPDATE dns_records SET name = ?, type = ?, value = ?, ttl = ?, priority = ?,
              weight = ?, port = ?, caa_flags = ?, caa_tag = ?, updated_at = ?
        WHERE id = ?`,
    )
      .bind(record.name, record.type, record.value, record.ttl, record.priority,
        record.weight, record.port, record.caaFlags, record.caaTag, now, existing.id)
      .run();
  } catch {
    return fail("That exact record already exists.", 409);
  }
  await bumpZone(env, zone.id);
  return json({
    ok: true,
    record: publicRecord({ id: existing.id, ...record, caa_flags: record.caaFlags, caa_tag: record.caaTag, created_at: existing.created_at, updated_at: now }),
  });
}

async function recordDelete(env, user, domain, recordId) {
  const zone = await ownZone(env, user.id, domain);
  if (!zone) return fail("Domain not found on your account.", 404);
  const res = await env.DB.prepare("DELETE FROM dns_records WHERE id = ? AND zone_id = ?")
    .bind(String(recordId || ""), zone.id)
    .run();
  if (!res.meta || !res.meta.changes) return fail("Record not found.", 404);
  await bumpZone(env, zone.id);
  return json({ ok: true });
}

// ---------- zone file / feed ----------
const zoneSerial = (zone) =>
  Math.floor(new Date(zone.updated_at).getTime() / 1000) % 4294967296;
const fqdn = (name, domain) => (name === "@" ? `${domain}.` : `${name}.${domain}.`);
const quoteTxt = (v) => `"${String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
function recordLine(r, domain) {
  const name = fqdn(r.name, domain);
  switch (r.type) {
    case "MX": return `${name} ${r.ttl} IN MX ${r.priority} ${r.value}.`;
    case "SRV": return `${name} ${r.ttl} IN SRV ${r.priority} ${r.weight} ${r.port} ${r.value === "." ? "." : r.value + "."}`;
    case "CAA": return `${name} ${r.ttl} IN CAA ${r.caa_flags} ${r.caa_tag} ${quoteTxt(r.value)}`;
    case "TXT": return `${name} ${r.ttl} IN TXT ${quoteTxt(r.value)}`;
    case "CNAME":
    case "NS": return `${name} ${r.ttl} IN ${r.type} ${r.value}.`;
    default: return `${name} ${r.ttl} IN ${r.type} ${r.value}`;
  }
}
function buildZoneFile(zone, records) {
  const lines = [
    `; ${zone.domain} — exported from Storocia zone manager`,
    `; Status: ${zone.status}. Serve this from your own authoritative server;`,
    `; Storocia/Pages cannot answer DNS queries itself.`,
    `$ORIGIN ${zone.domain}.`,
    `$TTL 3600`,
    `@ 3600 IN SOA ns1.${zone.domain}. hostmaster.${zone.domain}. (`,
    `  ${zoneSerial(zone)} ; serial`,
    `  7200       ; refresh`,
    `  3600       ; retry`,
    `  1209600    ; expire`,
    `  3600 )     ; minimum`,
  ];
  const nsRecords = records.filter((r) => r.type === "NS" && r.name === "@");
  if (!nsRecords.length)
    lines.push(`; No apex NS records managed here — add NS records naming your authoritative servers, and set the same nameservers at your registrar.`);
  for (const r of records) lines.push(recordLine(r, zone.domain));
  lines.push(
    `_storocia.${zone.domain}. 3600 IN TXT ${quoteTxt(`storocia-verify=${zone.txt_token}`)}`,
    "",
  );
  return lines.join("\n");
}
async function zoneFile(env, user, domain) {
  const zone = await ownZone(env, user.id, domain);
  if (!zone) return fail("Domain not found on your account.", 404);
  const records = await listRecords(env, zone.id);
  return new Response(buildZoneFile(zone, records), {
    status: 200,
    headers: {
      ...SECURITY_HEADERS,
      "content-type": "text/plain; charset=utf-8",
      "content-disposition": `attachment; filename="${domain}.zone"`,
    },
  });
}
async function feed(request, env) {
  if (!env.DNS_FEED_KEY)
    return fail("The DNS feed is not configured yet.", 503);
  const presented = String(request.headers.get("x-storocia-dns-key") || "");
  // Hash both sides first: constant-time compare with no length leak.
  const [a, b] = await Promise.all([sha256Bytes(presented), sha256Bytes(env.DNS_FEED_KEY)]);
  if (!presented || !constantTimeEqual(a, b)) return fail("Not allowed.", 401);
  const { results: zones } = await env.DB.prepare(
    "SELECT * FROM connected_domains WHERE status IN ('verified','dns-ready') ORDER BY domain",
  ).all();
  const out = [];
  for (const zone of zones || []) {
    const records = await listRecords(env, zone.id);
    out.push({
      domain: zone.domain,
      status: zone.status,
      serial: zoneSerial(zone),
      soa: {
        mname: `ns1.${zone.domain}`,
        rname: `hostmaster.${zone.domain}`,
        refresh: 7200,
        retry: 3600,
        expire: 1209600,
        minimum: 3600,
        ttl: 3600,
      },
      records: [
        ...records.map((r) => ({ ...publicRecord(r), fqdn: fqdn(r.name, zone.domain).replace(/\.$/, "") })),
        {
          id: null,
          name: "_storocia",
          fqdn: `_storocia.${zone.domain}`,
          type: "TXT",
          value: `storocia-verify=${zone.txt_token}`,
          ttl: 3600,
          priority: 0,
          weight: 0,
          port: 0,
          caaFlags: 0,
          caaTag: "",
        },
      ],
    });
  }
  return json({ ok: true, generatedAt: new Date().toISOString(), zones: out });
}

// ---------- routing ----------
async function readJsonBody(request) {
  const ct = String(request.headers.get("content-type") || "").toLowerCase();
  if (!ct.includes("application/json")) return { error: fail("Expected a JSON body.", 415) };
  if (Number(request.headers.get("content-length") || 0) > MAX_BODY)
    return { error: fail("Request too large.", 413) };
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

export async function onRequest({ request, env }) {
  try {
    const url = new URL(request.url);
    // Support both ?action= (how Pages routing reaches this file today) and
    // /api/dns/<action> pathnames if re-export files mount them later.
    const pathAction = url.pathname.replace(/\/$/, "").split("/").pop();
    const action = url.searchParams.get("action") ||
      (["check", "zonefile", "feed", "records"].includes(pathAction) ? pathAction : "");

    if (request.method === "GET") {
      if (action === "check") {
        const domain = validateDomain(url.searchParams.get("domain") || "");
        if (!domain) return fail("Please enter a valid domain, like example.com.");
        try {
          return json({ ok: true, check: await checkDomain(domain, null) });
        } catch {
          return fail("DNS lookup failed. Try again in a moment.", 502);
        }
      }
      if (!env.DB) return fail("DNS tools are not configured yet.", 503);
      if (action === "feed") return await feed(request, env);
      // Authenticated reads below.
      if ((request.headers.get("origin") || request.headers.get("referer")) && !originOk(request))
        return fail("Not signed in.", 401);
      const user = await currentUser(request, env);
      if (!user) return fail("Not signed in.", 401);
      if (action === "records" || action === "zonefile") {
        const domain = validateDomain(url.searchParams.get("domain") || "");
        if (!domain) return fail("Please enter a valid domain, like example.com.");
        if (action === "zonefile") return await zoneFile(env, user, domain);
        const zone = await ownZone(env, user.id, domain);
        if (!zone) return fail("Domain not found on your account.", 404);
        const records = await listRecords(env, zone.id);
        return json({ ok: true, domain, records: records.map(publicRecord) });
      }
      if (action && action !== "list") return fail("Unknown action.");
      const { results } = await env.DB.prepare(
        `SELECT z.*, (SELECT COUNT(*) FROM dns_records r WHERE r.zone_id = z.id) AS record_count
           FROM connected_domains z WHERE z.user_id = ? ORDER BY z.created_at`,
      )
        .bind(user.id)
        .all();
      return json({ ok: true, zones: (results || []).map((z) => publicZone(z, z.record_count)) });
    }

    if (request.method !== "POST")
      return fail("Method not allowed.", 405, { allow: "GET, POST" });
    if (!mutationGuard(request)) return fail("Request not allowed.", 403);
    if (!env.DB) return fail("DNS tools are not configured yet.", 503);
    const user = await currentUser(request, env);
    if (!user) return fail("Not signed in.", 401);
    const { body, error } = await readJsonBody(request);
    if (error) return error;
    const domain = validateDomain(body.domain || "");
    if (!domain) return fail("Please enter a valid domain, like example.com.");
    switch (String(body.action || "")) {
      case "add":
      case "zone-create":
        return await addZone(env, user, domain);
      case "verify":
        return await verifyZone(env, user, domain);
      case "remove":
      case "zone-delete":
        return await removeZone(env, user, domain);
      case "record-add":
        return await recordAdd(env, user, domain, body.record);
      case "record-update":
        return await recordUpdate(env, user, domain, body.recordId, body.record);
      case "record-delete":
        return await recordDelete(env, user, domain, body.recordId);
      case "record-list": {
        const zone = await ownZone(env, user.id, domain);
        if (!zone) return fail("Domain not found on your account.", 404);
        const records = await listRecords(env, zone.id);
        return json({ ok: true, domain, records: records.map(publicRecord) });
      }
      default:
        return fail("Unknown action.");
    }
  } catch {
    return fail("Something went wrong. Try again.", 500);
  }
}

export const _test = {
  validateDomain,
  validateHostname,
  validIpv4,
  validIpv6,
  normalizeRecordName,
  validateRecordInput,
  parseTxtData,
  buildZoneFile,
  constantTimeEqual,
};

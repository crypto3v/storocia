# Storocia on Cloudflare Pages — real Publish upload + real Turnstile

Prepared, **not deployed**. Static store in `public/` (from
`~/workspace/storocia-deploy/index.html`, text unchanged except the Publish
wiring listed at the bottom), Pages Functions in `functions/api/`:

- `GET /api/config` — returns the public Turnstile site key from env
  `TURNSTILE_SITE_KEY`.
- `POST /api/publish` — verifies the Turnstile token **server-side** with
  secret env `TURNSTILE_SECRET` (siteverify, hostname + action checked),
  validates fields (name, bundle ID `com.you.app` shape, version, description
  10–2000 chars, min iOS 6–9, category), validates files by extension **and
  magic bytes** (.deb = `!<arch>`, .ipa = PK zip; icon PNG/JPEG/WebP),
  size caps package 20 MiB / icon 2 MiB, then stores metadata (with
  SHA-256s, status `pending-review`) plus the package/icon files as chunked
  BLOB rows (<=768 KiB per chunk) in D1 binding `DB` (database `storocia`,
  tables from `schema.sql`). D1 instead of R2 so **no payment method/card**
  is needed. Nothing is auto-listed or publicly downloadable — review
  first, then add approved apps to the store/repo manually. No fake
  captcha anywhere.

## Dashboard steps (user's Cloudflare account, in browser)

1. **D1 database (free, no card)**: Dashboard → Storage & databases →
   D1 SQL Database → Create database → name `storocia`. Then open it →
   Console → paste the whole `schema.sql` from this folder → Execute
   (creates `submissions` + `submission_chunks`). Note the Database ID
   shown on its page for `wrangler.toml` if deploying with Wrangler.
   Do **not** activate R2 — it demands a payment method; D1 does not.
2. **Turnstile widget**: Dashboard → Turnstile → Add widget → name
   `storocia-publish`, hostnames: `storocia.us.ci`, `www.storocia.us.ci`,
   and the Pages hostname once known (`storocia.pages.dev` — add the exact
   `*.pages.dev` host the project gets; Turnstile allows adding it after).
   Widget mode: Managed. Copy **Site Key** (public) and **Secret Key**
   (never paste the secret into chat/files; type it only into Cloudflare).
3. **Pages project**: Dashboard → Workers & Pages → Create → Pages →
   Upload assets → project name `storocia` → upload the **contents of this
   folder** (`public/`, `functions/`, `wrangler.toml`, `schema.sql`) — or connect the
   GitHub repo if these files are pushed there first. No build command;
   output directory `public`. First deploy gives `storocia.pages.dev`
   (or similar) — test there before touching the domain.
   - Note: direct-upload in the dashboard only uploads static assets;
     **Functions require Wrangler or Git integration**. Preferred:
     push this folder to GitHub and connect the repo (root directory =
     `storocia-cloudflare`, build output `public`), or run
     `npx wrangler pages deploy public` locally after `wrangler login`.
4. **Bindings + env** (Pages project → Settings):
   - Functions → D1 database bindings → Add: variable name `DB`,
     database `storocia` (Production **and** Preview).
   - Environment variables → Production (and Preview):
     `TURNSTILE_SITE_KEY` = site key (plain text, public);
     `TURNSTILE_SECRET` = secret key (**Encrypt** / secret type).
   - Redeploy after adding bindings/vars (they don't apply to old deploys).
5. **Test on pages.dev**: open Publish, complete the real Turnstile check,
   submit a small test .deb/.ipa + icon. Expect “Submitted for review” +
   submission ID; check D1 → `storocia` → Console →
   `SELECT id,name,status,package_size FROM submissions;` shows the row and
   `SELECT kind,count(*) FROM submission_chunks GROUP BY kind;` shows
   package/icon chunks. Also test a bad file (renamed .txt)
   is rejected, and submitting without the check is rejected.
   Add the exact pages.dev hostname to the Turnstile widget (step 2)
   if verification fails on that host.
6. **Custom domain `storocia.us.ci` (replaces Koko at apex)**:
   Pages project → Custom domains → Set up a domain → `storocia.us.ci`,
   then again for `www.storocia.us.ci`.
   - **Apex problem**: DNS forbids a CNAME at the apex (`storocia.us.ci`
     itself), and int.yt has no ALIAS/flattening guarantee for a Pages
     target. The clean route is **moving nameservers to Cloudflare**:
     add `storocia.us.ci` as a Cloudflare zone (free plan), Cloudflare
     gives two nameservers, set them at DNSHE (replacing
     dns1–dns4.int.yt), wait for Active, then Pages custom domains create
     the apex + www records automatically with HTTPS. **Only do the
     nameserver move with the user's explicit approval in the browser** —
     it retires the int.yt DNS/proxy setup (Koko stops being served at
     apex/www; Koko itself at `koko-b7y.pages.dev` is untouched).
   - Alternative without moving NS: point only `www` (CNAME →
     `storocia.pages.dev`) via int.yt and keep apex on Koko — but then
     the store is not at the apex, which is not what the user chose.
   - Before switching, note current int.yt state for rollback: apex zone
     ID701 + www zone ID702 reverse-proxy → `koko-b7y.pages.dev` HTTPS 443.
     Rollback = restore int.yt nameservers at DNSHE + re-enable that proxy.
7. **Verify live**: `https://storocia.us.ci/` shows the store (not Koko),
   `www` works, `/Packages` + `/Release` return the repo index, the
   LegacyQS .deb downloads, and a real Publish submission lands in D1.
   iOS 9 Cydia TLS against Cloudflare HTTPS still needs an on-device test.

## Visible-text changes made for real wiring (flag to user)

Only these, everything else byte-identical to the deploy bundle:
1. Fake “I'm not a robot / Prototype check — runs only on this page” box →
   real Cloudflare Turnstile widget + “Loading verification…” /
   “Complete the verification above.” status.
2. “Please tick “I'm not a robot” before publishing.” →
   “Please complete the verification before publishing.”
3. “.deb / .ipa link” URL field → “.deb / .ipa file” file picker
   (real upload instead of a link).
4. “PNG, square works best. It only previews here for now.” →
   “PNG, square works best.”
5. “Prototype form — submitting doesn't upload or publish anything yet.” →
   “Submissions are uploaded for review before they appear in the store.”
   (Success/error toasts likewise say “Submitted for review”.)

## Limits / honesty notes

- 20 MiB package cap is ours, chosen for D1. **D1 limits, honestly:**
  free tier is 5 GB total storage across databases, 500 MB max per
  database, with per-row size limits (hence <=768 KiB chunks). D1 is a
  SQL database, not object storage — fine for small legacy .deb/.ipa
  submissions and review, **not ideal for large files or lots of them**;
  a few hundred 20 MiB packages would fill it. If Publish grows, move
  files to R2 later (needs payment method) or external hosting and keep
  only metadata in D1.
- Reassembling a submitted file: concatenate `submission_chunks.data`
  ordered by `idx` for that submission/kind (e.g. export via Wrangler
  `d1 execute` or a small script); verify against the stored SHA-256.
- Submissions are **pending review**, not instantly published — there is
  no admin UI; review via D1 Console, then list approved apps manually.
- Turnstile secret exists only as the encrypted `TURNSTILE_SECRET` env
  binding; the site key in `wrangler.toml` is a placeholder to replace.

## Opt-in (services by us)

- `POST /api/subscribe` — JSON `{email, consent:true, services:["storocia"|"koko"], "cf-turnstile-response":token}`.
  Explicit consent required, services allowlist, Turnstile verified server-side
  (action `subscribe`, same secret env). Stores in D1 `subscribers`
  (email unique, services JSON, consent_at, status, unsubscribe token hash).
  Duplicate email upserts; response is generic (no enumeration leak).
- Deploy update: run the `subscribers` table SQL from `schema.sql` in the D1
  Console (whole file is idempotent), upload changed `public/index.html`,
  `functions/api/subscribe.js`, `schema.sql` to GitHub; Pages redeploys.
  No new env vars/bindings needed.

// GET /api/config — public config only. The Turnstile SITE key is public by
// design; the SECRET key never leaves the server (env TURNSTILE_SECRET).
export async function onRequestGet({ env }) {
  return new Response(
    JSON.stringify({ turnstileSiteKey: env.TURNSTILE_SITE_KEY || "" }),
    {
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
      },
    },
  );
}

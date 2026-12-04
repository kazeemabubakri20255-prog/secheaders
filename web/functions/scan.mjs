// Netlify Function: GET /api/scan?url=<target>
// Returns the same JSON shape as `secheaders --json`.

import { gradeResponse } from "../lib/checks.mjs";
import { BlockedError, FetchError, fetchHeaders } from "../lib/fetch.mjs";

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
};

const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: JSON_HEADERS });

/** Core logic, separate from the Netlify wrapper so tests can inject fake network dependencies. */
export async function scan(target, deps) {
  try {
    const fetched = await fetchHeaders(target, deps);
    return reply(200, { url: fetched.url, status: fetched.status, ...gradeResponse(fetched.headers, fetched.setCookies) });
  } catch (err) {
    if (err instanceof BlockedError) return reply(400, { error: err.message });
    if (err instanceof FetchError) return reply(502, { error: `could not fetch the site: ${err.message}` });
    return reply(500, { error: "unexpected error" });
  }
}

export default async (req) => {
  if (req.method !== "GET") return reply(405, { error: "use GET" });
  const target = new URL(req.url).searchParams.get("url");
  return scan(target ?? "");
};

export const config = { path: "/api/scan" };

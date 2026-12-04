import assert from "node:assert/strict";
import http from "node:http";
import { test } from "node:test";

import { scan } from "../functions/scan.mjs";
import { collectHeaders, fetchHeaders, requestPinned } from "../lib/fetch.mjs";

const PUBLIC = async () => [{ address: "93.184.215.14", family: 4 }];

// A fake network: maps "https://host/path" to { status, rawHeaders }.
function fakeRequest(routes, calls = []) {
  return async (url, pinned) => {
    calls.push({ url: url.toString(), pinned: pinned.address });
    const route = routes[url.toString()];
    if (!route) throw new Error(`no route for ${url}`);
    return route;
  };
}

const HARDENED = [
  "Strict-Transport-Security", "max-age=31536000",
  "Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'",
  "X-Content-Type-Options", "nosniff",
  "Referrer-Policy", "no-referrer",
  "Permissions-Policy", "geolocation=()",
];

test("collectHeaders lowercases, joins duplicates and keeps Set-Cookie separate", () => {
  const { headers, setCookies } = collectHeaders([
    "X-Test", "a", "x-test", "b", "Set-Cookie", "a=1; Secure", "Set-Cookie", "b=2",
  ]);
  assert.equal(headers["x-test"], "a, b");
  assert.deepEqual(setCookies, ["a=1; Secure", "b=2"]);
});

test("a hardened site grades A through the full scan", async () => {
  const res = await scan("example.com", {
    resolver: PUBLIC,
    request: fakeRequest({ "https://example.com/": { status: 200, rawHeaders: HARDENED } }),
  });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.grade, "A");
  assert.equal(body.score, 100);
  assert.equal(body.url, "https://example.com/");
});

test("redirects are followed and each hop is pinned to a checked address", async () => {
  const calls = [];
  const out = await fetchHeaders("http://example.com", {
    resolver: PUBLIC,
    request: fakeRequest(
      {
        "http://example.com/": { status: 301, rawHeaders: ["Location", "https://www.example.com/"] },
        "https://www.example.com/": { status: 200, rawHeaders: HARDENED },
      },
      calls,
    ),
  });
  assert.equal(out.url, "https://www.example.com/");
  assert.equal(calls.length, 2);
  assert.ok(calls.every((c) => c.pinned === "93.184.215.14"));
});

test("a redirect to an internal address is blocked", async () => {
  const resolver = async (host) =>
    host === "evil.example" ? [{ address: "93.184.215.14", family: 4 }] : [{ address: "169.254.169.254", family: 4 }];
  const res = await scan("https://evil.example", {
    resolver,
    request: fakeRequest({
      "https://evil.example/": { status: 302, rawHeaders: ["Location", "http://metadata.internal/latest/"] },
    }),
  });
  assert.equal(res.status, 400);
  assert.match((await res.json()).error, /private or reserved/);
});

test("a redirect to a non-http scheme is blocked", async () => {
  const res = await scan("https://example.com", {
    resolver: PUBLIC,
    request: fakeRequest({ "https://example.com/": { status: 302, rawHeaders: ["Location", "file:///etc/passwd"] } }),
  });
  assert.equal(res.status, 400);
});

test("redirect loops stop", async () => {
  const res = await scan("https://example.com/a", {
    resolver: PUBLIC,
    request: fakeRequest({
      "https://example.com/a": { status: 302, rawHeaders: ["Location", "/b"] },
      "https://example.com/b": { status: 302, rawHeaders: ["Location", "/a"] },
    }),
  });
  assert.equal(res.status, 502);
  assert.match((await res.json()).error, /redirects/);
});

test("a direct internal target never reaches the network", async () => {
  const calls = [];
  const res = await scan("http://127.0.0.1", {
    resolver: async () => [{ address: "127.0.0.1", family: 4 }],
    request: fakeRequest({}, calls),
  });
  assert.equal(res.status, 400);
  assert.equal(calls.length, 0);
});

test("requestPinned connects to the pinned address, not whatever DNS says now", async () => {
  // A local server stands in for the "checked" address; the hostname in the URL doesn't resolve
  // anywhere useful, proving the socket goes to the pinned IP.
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "X-Seen-Host": req.headers.host });
    res.end("body that should not be read");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  try {
    const url = new URL(`http://pinned-host.invalid:${port}/`);
    const out = await requestPinned(url, { address: "127.0.0.1", family: 4 });
    assert.equal(out.status, 200);
    const { headers } = collectHeaders(out.rawHeaders);
    assert.equal(headers["x-seen-host"], `pinned-host.invalid:${port}`);
  } finally {
    server.close();
  }
});

test("only GET is accepted by the HTTP handler", async () => {
  const handler = (await import("../functions/scan.mjs")).default;
  const res = await handler(new Request("https://site.test/api/scan?url=example.com", { method: "POST" }));
  assert.equal(res.status, 405);
});

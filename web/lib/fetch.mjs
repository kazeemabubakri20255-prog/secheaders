// Fetch response headers for a URL with SSRF protections:
//  - the hostname is resolved once and every address checked (guard.resolvePublic);
//  - the connection is pinned to that checked address, so a second DNS answer
//    (DNS rebinding) can't redirect the socket somewhere private;
//  - redirects are followed manually and each hop is validated from scratch;
//  - only headers are read: the body is never downloaded.

import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";

import { BlockedError, parseTarget, resolvePublic } from "./guard.mjs";

export class FetchError extends Error {}

const MAX_REDIRECTS = 5;
const TIMEOUT_MS = 8000;
const USER_AGENT = "secheaders-web (security header audit; +https://github.com/kazeemabubakri20255-prog/secheaders)";

export async function systemResolver(hostname) {
  return dns.lookup(hostname, { all: true, verbatim: true });
}

/** One GET to a pinned address. Resolves with { status, rawHeaders } as soon as headers arrive. */
export function requestPinned(url, pinned, { timeout = TIMEOUT_MS } = {}) {
  const mod = url.protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    const req = mod.request(
      {
        protocol: url.protocol,
        hostname: url.hostname.replace(/^\[|\]$/g, ""),
        port: url.port || (url.protocol === "https:" ? 443 : 80),
        path: `${url.pathname}${url.search}`,
        method: "GET",
        headers: { "User-Agent": USER_AGENT, Accept: "text/html,*/*;q=0.8" },
        timeout,
        // Pin the socket to the address that passed the guard. Node may ask for one
        // address or, with options.all, for an array.
        lookup: (_host, options, callback) => {
          if (options?.all) callback(null, [{ address: pinned.address, family: pinned.family }]);
          else callback(null, pinned.address, pinned.family);
        },
      },
      (res) => {
        const result = { status: res.statusCode ?? 0, rawHeaders: res.rawHeaders };
        res.destroy(); // headers only; never read the body
        resolve(result);
      },
    );
    req.on("timeout", () => req.destroy(new FetchError(`timed out after ${timeout / 1000}s`)));
    req.on("error", (err) => reject(err instanceof FetchError ? err : new FetchError(err.message)));
    req.end();
  });
}

/** rawHeaders [k, v, k, v...] -> { headers: {lowercased: joined}, setCookies: [...] } */
export function collectHeaders(rawHeaders) {
  const headers = {};
  const setCookies = [];
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const name = rawHeaders[i].toLowerCase();
    const value = rawHeaders[i + 1];
    if (name === "set-cookie") setCookies.push(value);
    else headers[name] = name in headers ? `${headers[name]}, ${value}` : value;
  }
  return { headers, setCookies };
}

/**
 * Validate, resolve, fetch and follow redirects. Dependencies are injectable for tests:
 * resolver(hostname) -> [{address, family}], request(url, pinned) -> {status, rawHeaders}.
 */
export async function fetchHeaders(input, { resolver = systemResolver, request = requestPinned } = {}) {
  let url = parseTarget(input);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const pinned = await resolvePublic(url.hostname, resolver);
    const { status, rawHeaders } = await request(url, pinned);
    const { headers, setCookies } = collectHeaders(rawHeaders);

    if (status >= 300 && status < 400 && headers.location) {
      let next;
      try {
        next = new URL(headers.location, url).toString();
      } catch {
        throw new FetchError("the site sent an invalid redirect");
      }
      url = parseTarget(next); // re-validates scheme, credentials and port for the new hop
      continue;
    }
    return { url: url.toString(), status, headers, setCookies };
  }
  throw new FetchError(`stopped after ${MAX_REDIRECTS} redirects`);
}

export { BlockedError };

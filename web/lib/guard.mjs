// SSRF guard. The web version fetches URLs that visitors type in, so every target is checked
// before any connection is made: scheme, credentials, port, and every address the hostname
// resolves to. Redirects go through the same checks (see fetch.mjs).

import net from "node:net";

export class BlockedError extends Error {}

const MAX_URL_LENGTH = 2048;
const ALLOWED_PORTS = new Set(["", "80", "443"]);

// Ranges that must never be reachable from the scanner: private networks, loopback,
// link-local (including cloud metadata at 169.254.169.254), CGNAT, documentation,
// benchmarking, multicast and reserved space.
const BLOCKED_V4 = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
  ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24],
  ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
];
const BLOCKED_V6 = [
  ["::", 128], ["::1", 128], ["64:ff9b::", 96], ["64:ff9b:1::", 48], ["100::", 64],
  ["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8],
];

const blockList = new net.BlockList();
for (const [addr, prefix] of BLOCKED_V4) blockList.addSubnet(addr, prefix, "ipv4");
for (const [addr, prefix] of BLOCKED_V6) blockList.addSubnet(addr, prefix, "ipv6");

/** True only for a syntactically valid IP that is not in any blocked range. */
export function isPublicAddress(address) {
  const family = net.isIP(address);
  if (family === 0) return false;
  if (family === 6) {
    // IPv4-mapped / -compatible IPv6 (::ffff:10.0.0.1) is judged by its embedded IPv4 address.
    const mapped = address.toLowerCase().match(/^::(?:ffff:)?(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPublicAddress(mapped[1]);
    return !blockList.check(address, "ipv6");
  }
  return !blockList.check(address, "ipv4");
}

/** Parse and validate a user-supplied URL. Returns a URL object or throws BlockedError. */
export function parseTarget(input) {
  if (typeof input !== "string" || input.trim() === "") throw new BlockedError("enter a URL to scan");
  let text = input.trim();
  if (text.length > MAX_URL_LENGTH) throw new BlockedError("URL is too long");
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) text = `https://${text}`;

  let url;
  try {
    url = new URL(text);
  } catch {
    throw new BlockedError("that doesn't look like a valid URL");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new BlockedError("only http:// and https:// URLs can be scanned");
  }
  if (url.username || url.password) throw new BlockedError("URLs with embedded credentials are not allowed");
  if (!ALLOWED_PORTS.has(url.port)) throw new BlockedError("only the standard ports 80 and 443 are allowed");
  if (!url.hostname) throw new BlockedError("the URL has no host");
  url.hash = "";
  return url;
}

/**
 * Resolve a hostname and require every returned address to be public.
 * Rejecting when *any* record is private stops mixed public/private DNS answers.
 * resolver(hostname) must return [{ address, family }].
 */
export async function resolvePublic(hostname, resolver) {
  const bare = hostname.replace(/^\[|\]$/g, ""); // URL keeps brackets on IPv6 literals
  let records;
  try {
    records = await resolver(bare);
  } catch {
    throw new BlockedError(`could not resolve ${hostname}`);
  }
  if (!records?.length) throw new BlockedError(`could not resolve ${hostname}`);
  for (const r of records) {
    if (!isPublicAddress(r.address)) {
      throw new BlockedError(`${hostname} resolves to a private or reserved address, which can't be scanned`);
    }
  }
  return records[0];
}

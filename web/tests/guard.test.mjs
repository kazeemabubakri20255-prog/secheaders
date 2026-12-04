import assert from "node:assert/strict";
import { test } from "node:test";

import { BlockedError, isPublicAddress, parseTarget, resolvePublic } from "../lib/guard.mjs";

test("public addresses are allowed", () => {
  for (const ip of ["93.184.215.14", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "2001:4860:4860::8888"]) {
    assert.equal(isPublicAddress(ip), true, ip);
  }
});

test("private, loopback, link-local and metadata addresses are blocked", () => {
  const blocked = [
    "127.0.0.1", "10.0.0.5", "172.16.0.1", "172.31.255.255", "192.168.1.1",
    "169.254.169.254", // cloud metadata
    "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255",
    "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1",
    "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", // IPv4-mapped IPv6
    "64:ff9b::a00:1", // NAT64 mapping of 10.0.0.1
    "2002:a00:1::1", // 6to4 mapping of 10.0.0.1
  ];
  for (const ip of blocked) assert.equal(isPublicAddress(ip), false, ip);
});

test("non-IP strings are not public addresses", () => {
  assert.equal(isPublicAddress("localhost"), false);
  assert.equal(isPublicAddress(""), false);
});

test("parseTarget adds https and drops the fragment", () => {
  const url = parseTarget("example.com/path#frag");
  assert.equal(url.toString(), "https://example.com/path");
});

test("parseTarget rejects unsafe schemes, credentials and ports", () => {
  for (const bad of [
    "file:///etc/passwd",
    "gopher://example.com",
    "ftp://example.com",
    "javascript:alert(1)",
    "https://user:pass@example.com",
    "https://example.com:22",
    "http://example.com:6379",
    "",
    "   ",
    `https://example.com/${"a".repeat(3000)}`,
  ]) {
    assert.throws(() => parseTarget(bad), BlockedError, bad);
  }
});

test("resolvePublic returns the first address when all are public", async () => {
  const pinned = await resolvePublic("example.com", async () => [
    { address: "93.184.215.14", family: 4 },
    { address: "2606:2800:21f:cb07:6820:80da:af6b:8b2c", family: 6 },
  ]);
  assert.equal(pinned.address, "93.184.215.14");
});

test("resolvePublic rejects a hostname with any private record", async () => {
  await assert.rejects(
    resolvePublic("mixed.example", async () => [
      { address: "93.184.215.14", family: 4 },
      { address: "10.0.0.1", family: 4 },
    ]),
    BlockedError,
  );
});

test("resolvePublic rejects hosts that resolve to loopback, e.g. localhost", async () => {
  await assert.rejects(resolvePublic("localhost", async () => [{ address: "127.0.0.1", family: 4 }]), BlockedError);
});

test("resolvePublic turns resolver failures into a clear error", async () => {
  await assert.rejects(
    resolvePublic("nope.invalid", async () => {
      throw new Error("ENOTFOUND");
    }),
    /could not resolve/,
  );
});

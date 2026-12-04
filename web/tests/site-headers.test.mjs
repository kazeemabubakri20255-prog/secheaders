import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { gradeResponse } from "../lib/checks.mjs";

// The site should pass its own audit: grade the headers it ships in web/public/_headers.
test("the secheaders website grades A on its own checks", () => {
  const text = readFileSync(new URL("../public/_headers", import.meta.url), "utf8");
  const headers = {};
  for (const line of text.split("\n")) {
    const m = line.match(/^\s+([A-Za-z-]+):\s*(.+)$/);
    if (m) headers[m[1].toLowerCase()] = m[2].trim();
  }
  const out = gradeResponse(headers);
  assert.equal(out.grade, "A");
  assert.equal(out.score, 100);
  assert.ok(!headers["content-security-policy"].includes("unsafe-inline"));
});

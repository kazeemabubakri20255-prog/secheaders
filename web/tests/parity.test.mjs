import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { gradeResponse } from "../lib/checks.mjs";

// Same cases as tests/test_fixtures.py: the website and the CLI must agree.
const cases = JSON.parse(readFileSync(new URL("../../tests/fixtures/cases.json", import.meta.url)));

for (const c of cases) {
  test(`parity: ${c.name}`, () => {
    const out = gradeResponse(c.headers, c.set_cookies);
    assert.equal(out.score, c.score);
    assert.equal(out.grade, c.grade);
    if (c.csp_level) {
      assert.equal(out.results.find((r) => r.name === "Content-Security-Policy").level, c.csp_level);
    }
  });
}

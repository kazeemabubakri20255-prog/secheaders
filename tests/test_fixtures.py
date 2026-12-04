"""Shared cases also run by web/tests/parity.test.mjs, so the CLI and the website grade the same way."""

import json
from pathlib import Path

import pytest

from secheaders.checks import check_cookie, check_headers, grade, parse_set_cookie, score

CASES = json.loads((Path(__file__).parent / "fixtures" / "cases.json").read_text())


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_case(case):
    results = check_headers(case["headers"])
    for raw in case["set_cookies"]:
        results.extend(check_cookie(parse_set_cookie(raw)))
    assert score(results) == case["score"]
    assert grade(score(results)) == case["grade"]

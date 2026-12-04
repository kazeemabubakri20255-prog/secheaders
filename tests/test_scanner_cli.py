import json

import httpx
import pytest

from secheaders import cli
from secheaders.checks import Level
from secheaders.report import to_json, to_table
from secheaders.scanner import ScanError, scan

HARDENED = {
    "strict-transport-security": "max-age=31536000",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "geolocation=()",
}


def client_returning(headers, *, status=200, set_cookies=None):
    def handler(request):
        h = httpx.Headers(headers)
        for c in set_cookies or []:
            h = httpx.Headers(list(h.multi_items()) + [("set-cookie", c)])
        return httpx.Response(status, headers=h, text="ok")

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_scan_adds_scheme_and_grades_hardened_site():
    report = scan("example.com", client=client_returning(HARDENED))
    assert report.url.startswith("https://")
    assert report.grade == "A"
    assert report.score == 100


def test_scan_flags_bare_site_and_parses_cookies():
    report = scan("https://x", client=client_returning({}, set_cookies=["sid=1; Path=/"]))
    assert report.grade == "F"
    names = {r.name for r in report.results if r.level is Level.FAIL}
    assert "Strict-Transport-Security" in names
    assert any(r.name == "Cookie sid: Secure" and r.level is Level.FAIL for r in report.results)


def test_scan_wraps_transport_errors():
    def boom(request):
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(ScanError, match="could not fetch"):
        scan("https://x", client=httpx.Client(transport=httpx.MockTransport(boom)))


def test_json_output_is_valid_and_complete():
    report = scan("https://x", client=client_returning(HARDENED))
    data = json.loads(to_json(report))
    assert data["grade"] == "A"
    assert data["summary"]["pass"] >= 5
    assert data["results"]


def test_table_output_has_header_and_counts():
    out = to_table(scan("https://x", client=client_returning(HARDENED)))
    assert "grade A" in out
    assert "pass:" in out


def test_cli_exit_codes(monkeypatch):
    # hardened site: no findings → exit 0
    monkeypatch.setattr(cli, "scan", lambda url, **kw: scan(url, client=client_returning(HARDENED)))
    assert cli.main(["example.com", "--no-color"]) == cli.EXIT_OK

    # bare site: FAIL present → exit 1 by default, and --fail-on never → exit 0
    monkeypatch.setattr(cli, "scan", lambda url, **kw: scan(url, client=client_returning({})))
    assert cli.main(["example.com", "--no-color"]) == cli.EXIT_FINDINGS
    assert cli.main(["example.com", "--fail-on", "never"]) == cli.EXIT_OK


def test_cli_error_exit(monkeypatch):
    def boom(url, **kw):
        raise ScanError("could not fetch")

    monkeypatch.setattr(cli, "scan", boom)
    assert cli.main(["example.com"]) == cli.EXIT_ERROR

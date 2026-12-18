import pytest

from secheaders.checks import (
    Cookie,
    Level,
    check_cookie,
    check_headers,
    grade,
    parse_csp,
    parse_set_cookie,
    score,
)


def by_name(results, prefix):
    return next(r for r in results if r.name.startswith(prefix))


def test_fully_hardened_headers_pass():
    headers = {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "permissions-policy": "geolocation=()",
    }
    results = check_headers(headers)
    assert all(r.level is Level.PASS for r in results if r.level is not Level.INFO)
    assert score(results) == 100
    assert grade(100) == "A"


def test_bare_response_fails_critical_headers():
    results = check_headers({})
    fails = {r.name for r in results if r.level is Level.FAIL}
    assert "Strict-Transport-Security" in fails
    assert "Content-Security-Policy" in fails
    assert "X-Content-Type-Options" in fails
    assert score(results) < 60
    assert grade(score(results)) == "F"


def test_hsts_short_max_age_warns():
    assert by_name(check_headers({"strict-transport-security": "max-age=100"}), "Strict").level is Level.WARN


def test_csp_with_unsafe_inline_warns():
    r = by_name(
        check_headers({"content-security-policy": "default-src 'self' 'unsafe-inline'"}), "Content-Security"
    )
    assert r.level is Level.WARN


def test_frame_ancestors_in_csp_satisfies_framing():
    r = by_name(check_headers({"content-security-policy": "frame-ancestors 'none'"}), "X-Frame-Options")
    assert r.level is Level.PASS


def test_xfo_header_alone_satisfies_framing():
    r = by_name(check_headers({"x-frame-options": "DENY"}), "X-Frame-Options")
    assert r.level is Level.PASS


def test_server_version_banner_warns():
    r = by_name(check_headers({"server": "nginx/1.25.1"}), "Server")
    assert r.level is Level.WARN


def test_server_without_version_is_info():
    r = by_name(check_headers({"server": "cloudflare"}), "Server")
    assert r.level is Level.INFO


def test_score_floors_at_zero():
    assert score([type("R", (), {"level": Level.FAIL})() for _ in range(10)]) == 0


def test_grade_boundaries():
    assert [grade(v) for v in (95, 85, 75, 65, 40)] == ["A", "B", "C", "D", "F"]


def test_parse_and_check_cookie():
    c = parse_set_cookie("sid=abc123; Secure; HttpOnly; SameSite=Strict; Path=/")
    assert (c.name, c.secure, c.httponly, c.samesite) == ("sid", True, True, "Strict")
    assert all(r.level is Level.PASS for r in check_cookie(c))


def test_insecure_cookie_flags():
    results = check_cookie(Cookie(name="sid"))
    levels = {r.name.split(": ")[1]: r.level for r in results}
    assert levels["Secure"] is Level.FAIL
    assert levels["HttpOnly"] is Level.WARN
    assert levels["SameSite"] is Level.WARN


def test_samesite_none_warns():
    c = parse_set_cookie("sid=x; Secure; SameSite=None")
    samesite = next(r for r in check_cookie(c) if r.name.endswith("SameSite"))
    assert samesite.level is Level.WARN


# Content-Security-Policy analysis


def csp_result(headers):
    return by_name(check_headers(headers), "Content-Security")


def test_hash_only_scripts_with_inline_styles_pass():
    r = csp_result(
        {
            "content-security-policy": "default-src 'none'; script-src 'self' 'sha256-abc='; "
            "style-src 'self' 'unsafe-inline'; object-src 'none'"
        }
    )
    assert r.level is Level.PASS
    assert "inline styles" in r.detail


def test_unsafe_inline_is_ignored_when_a_nonce_is_present():
    r = csp_result({"content-security-policy": "script-src 'nonce-r4nd' 'unsafe-inline'; object-src 'none'"})
    assert r.level is Level.PASS


def test_script_src_falls_back_to_default_src():
    r = csp_result({"content-security-policy": "default-src 'self' 'unsafe-eval'"})
    assert r.level is Level.WARN
    assert "unsafe-eval" in r.detail


def test_wildcard_script_source_warns_unless_strict_dynamic():
    wide = csp_result({"content-security-policy": "script-src https:; object-src 'none'"})
    assert wide.level is Level.WARN and "any host" in wide.detail
    strict = csp_result(
        {"content-security-policy": "script-src 'nonce-x' 'strict-dynamic' https:; object-src 'none'"}
    )
    assert strict.level is Level.PASS


def test_policy_without_script_or_default_src_warns():
    r = csp_result({"content-security-policy": "frame-ancestors 'none'"})
    assert r.level is Level.WARN
    assert "scripts are unrestricted" in r.detail


def test_object_src_must_be_restricted():
    r = csp_result({"content-security-policy": "script-src 'self'"})
    assert r.level is Level.WARN and "object-src" in r.detail


def test_report_only_policy_does_not_count():
    r = csp_result({"content-security-policy-report-only": "default-src 'self'"})
    assert r.level is Level.FAIL
    assert "Report-Only" in r.detail


def test_multiple_policies_only_share_common_weaknesses():
    # The second policy blocks inline script, so the combination is safe.
    r = csp_result(
        {
            "content-security-policy": "default-src 'self' 'unsafe-inline', "
            "script-src 'self'; object-src 'none'"
        }
    )
    assert r.level is Level.PASS


def test_parse_csp_keeps_the_first_duplicate_directive():
    assert parse_csp("script-src 'self'; SCRIPT-SRC *") == {"script-src": ["'self'"]}


# Cross-origin isolation headers: reported, never graded


@pytest.mark.parametrize(
    ("headers", "detail"),
    [
        ({}, "not set"),
        ({"cross-origin-opener-policy": "same-origin"}, "same-origin"),
        ({"cross-origin-opener-policy": 'same-origin; report-to="x"'}, "same-origin"),
        ({"cross-origin-opener-policy": "unsafe-none"}, "same as not setting it"),
        ({"cross-origin-opener-policy": "bogus"}, "unrecognised"),
    ],
)
def test_coop_is_reported(headers, detail):
    r = by_name(check_headers(headers), "Cross-Origin-Opener")
    assert r.level is Level.INFO and detail in r.detail


@pytest.mark.parametrize(
    ("value", "detail"), [(None, "not set"), ("same-site", "same-site"), ("nope", "unrecognised")]
)
def test_corp_is_reported(value, detail):
    headers = {} if value is None else {"cross-origin-resource-policy": value}
    r = by_name(check_headers(headers), "Cross-Origin-Resource")
    assert r.level is Level.INFO and detail in r.detail


def test_cross_origin_headers_never_change_the_score():
    base = {"strict-transport-security": "max-age=31536000", "x-content-type-options": "nosniff"}
    with_them = {
        **base,
        "cross-origin-opener-policy": "same-origin",
        "cross-origin-resource-policy": "same-origin",
    }
    assert score(check_headers(base)) == score(check_headers(with_them))


@pytest.mark.parametrize(
    ("value", "detail"),
    [
        (None, "not set"),
        ("0", "as recommended"),
        ("1; mode=block", "send 0 or remove it"),
        ("1", "send 0 or remove it"),
        ("yes", "unrecognised"),
    ],
)
def test_x_xss_protection_is_reported_not_graded(value, detail):
    headers = {} if value is None else {"x-xss-protection": value}
    r = by_name(check_headers(headers), "X-XSS-Protection")
    assert r.level is Level.INFO and detail in r.detail
    assert score(check_headers(headers)) == score(check_headers({}))

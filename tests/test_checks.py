from secheaders.checks import (
    Cookie,
    Level,
    check_cookie,
    check_headers,
    grade,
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
    assert all(r.level is Level.PASS for r in results)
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

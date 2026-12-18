"""The individual header and cookie checks, and how each result is graded."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Level(str, Enum):
    PASS = "pass"  # present and configured safely
    WARN = "warn"  # present but weak, or a recommended header that is missing
    FAIL = "fail"  # a security-critical header is missing or misconfigured
    INFO = "info"  # informational, no grade


@dataclass(frozen=True)
class Result:
    name: str
    level: Level
    detail: str
    value: str | None = None


# Points lost per result, used to turn a set of results into a 0-100 score.
_PENALTY = {Level.FAIL: 20, Level.WARN: 7, Level.PASS: 0, Level.INFO: 0}


def score(results: list[Result]) -> int:
    graded = [r for r in results if r.level is not Level.INFO]
    if not graded:
        return 100
    lost = sum(_PENALTY[r.level] for r in graded)
    return max(0, 100 - lost)


def grade(value: int) -> str:
    for threshold, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if value >= threshold:
            return letter
    return "F"


def _hsts(value: str | None) -> Result:
    name = "Strict-Transport-Security"
    if value is None:
        return Result(name, Level.FAIL, "missing: browsers may use plain HTTP")
    max_age = 0
    for part in value.lower().split(";"):
        part = part.strip()
        if part.startswith("max-age="):
            try:
                max_age = int(part.split("=", 1)[1])
            except ValueError:
                max_age = 0
    if max_age == 0:
        return Result(name, Level.FAIL, "max-age is 0 or unparseable", value)
    if max_age < 15552000:  # 180 days
        return Result(name, Level.WARN, f"max-age {max_age}s is under the recommended 15552000s", value)
    return Result(name, Level.PASS, f"max-age {max_age}s", value)


# ---- Content-Security-Policy analysis -------------------------------------------------------------
#
# A policy is only as strong as what it lets scripts do, so the analysis looks at the effective
# script and object sources (falling back to default-src, as browsers do) rather than at whether
# "unsafe-inline" appears anywhere. Inline *styles* can't run code, so style-src 'unsafe-inline'
# is reported but not penalised.

_HASH_OR_NONCE = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")
_ANYWHERE = {"*", "http:", "https:", "data:"}


def parse_csp(policy: str) -> dict[str, list[str]]:
    """One serialized policy -> {directive: [sources]}, lowercased. The first occurrence wins."""
    out: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.strip().split()
        if tokens and tokens[0].lower() not in out:
            out[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return out


def _effective(policy: dict[str, list[str]], directive: str) -> list[str] | None:
    return policy.get(directive, policy.get("default-src"))


def csp_weaknesses(policy: dict[str, list[str]]) -> dict[str, str]:
    """Weaknesses of a single policy, keyed so several policies can be intersected."""
    found: dict[str, str] = {}
    scripts = _effective(policy, "script-src")
    if scripts is None:
        found["script-unrestricted"] = "no script-src or default-src, so scripts are unrestricted"
    else:
        strict_dynamic = "'strict-dynamic'" in scripts
        hashed = any(src.startswith(_HASH_OR_NONCE) for src in scripts)
        # With a hash or nonce present, browsers ignore 'unsafe-inline' (CSP Level 2).
        if "'unsafe-inline'" in scripts and not hashed:
            found["script-unsafe-inline"] = "script 'unsafe-inline' lets injected inline scripts run"
        if "'unsafe-eval'" in scripts:
            found["script-unsafe-eval"] = "script 'unsafe-eval' allows eval()"
        # 'strict-dynamic' makes CSP3 browsers ignore host and scheme sources.
        wide = sorted(_ANYWHERE.intersection(scripts))
        if wide and not strict_dynamic:
            found["script-anywhere"] = f"script source {wide[0]} allows scripts from any host"
    objects = _effective(policy, "object-src")
    if objects is None or _ANYWHERE.intersection(objects):
        found["object-unrestricted"] = "object-src is unrestricted (set object-src 'none')"
    return found


def _csp(headers: dict[str, str]) -> Result:
    name = "Content-Security-Policy"
    value = headers.get("content-security-policy")
    if value is None:
        if headers.get("content-security-policy-report-only") is not None:
            return Result(
                name,
                Level.FAIL,
                "only Content-Security-Policy-Report-Only: violations are reported, not blocked",
                headers["content-security-policy-report-only"],
            )
        return Result(name, Level.FAIL, "missing: no policy restricting resource loading")
    # Several policies (comma-separated) must all allow a resource, so a weakness counts only
    # when every policy has it.
    policies = [parse_csp(p) for p in value.split(",") if p.strip()]
    if not policies:
        return Result(name, Level.FAIL, "present but empty", value)
    common = csp_weaknesses(policies[0])
    for p in policies[1:]:
        other = csp_weaknesses(p)
        common = {k: v for k, v in common.items() if k in other}
    if common:
        return Result(name, Level.WARN, "; ".join(common.values()), value)
    styles = [_effective(p, "style-src") or [] for p in policies]
    if all("'unsafe-inline'" in s for s in styles):
        return Result(
            name, Level.PASS, "scripts restricted; inline styles allowed (they can't run code)", value
        )
    return Result(name, Level.PASS, "scripts restricted", value)


def _x_content_type(value: str | None) -> Result:
    name = "X-Content-Type-Options"
    if value is None:
        return Result(name, Level.FAIL, "missing: MIME sniffing is not disabled")
    if value.strip().lower() != "nosniff":
        return Result(name, Level.WARN, "present but not 'nosniff'", value)
    return Result(name, Level.PASS, "nosniff", value)


def _frame(headers: dict[str, str]) -> Result:
    name = "X-Frame-Options / CSP frame-ancestors"
    xfo = headers.get("x-frame-options")
    csp = headers.get("content-security-policy", "").lower()
    if "frame-ancestors" in csp:
        return Result(name, Level.PASS, "controlled via CSP frame-ancestors", csp)
    if xfo is None:
        return Result(name, Level.FAIL, "missing: page can be framed (clickjacking)")
    if xfo.strip().lower() not in ("deny", "sameorigin"):
        return Result(name, Level.WARN, "present but not DENY/SAMEORIGIN", xfo)
    return Result(name, Level.PASS, xfo.strip(), xfo)


def _referrer(value: str | None) -> Result:
    name = "Referrer-Policy"
    if value is None:
        return Result(name, Level.WARN, "missing: default referrer behaviour applies")
    weak = {"unsafe-url", "no-referrer-when-downgrade", ""}
    if value.strip().lower() in weak:
        return Result(name, Level.WARN, "present but leaks the referrer broadly", value)
    return Result(name, Level.PASS, value.strip(), value)


# Cross-origin isolation headers are reported but not graded: the right value depends on whether the
# site needs popups or embeds from other origins, so a missing header isn't a mistake by itself.
_COOP_VALUES = {"same-origin", "same-origin-allow-popups", "unsafe-none", "noopener-allow-popups"}
_CORP_VALUES = {"same-origin", "same-site", "cross-origin"}


def _coop(value: str | None) -> Result:
    name = "Cross-Origin-Opener-Policy"
    if value is None:
        return Result(name, Level.INFO, "not set: pages this site opens can keep a reference to it")
    v = value.split(";")[0].strip().lower()
    if v not in _COOP_VALUES:
        return Result(name, Level.INFO, "unrecognised value, browsers ignore it", value)
    if v == "unsafe-none":
        return Result(name, Level.INFO, "unsafe-none: same as not setting it", value)
    return Result(name, Level.INFO, v, value)


def _corp(value: str | None) -> Result:
    name = "Cross-Origin-Resource-Policy"
    if value is None:
        return Result(name, Level.INFO, "not set: any site may embed this response")
    v = value.strip().lower()
    if v not in _CORP_VALUES:
        return Result(name, Level.INFO, "unrecognised value, browsers ignore it", value)
    return Result(name, Level.INFO, v, value)


def _xxss(value: str | None) -> Result:
    """X-XSS-Protection switched on an "XSS auditor" that only old browsers had. Modern browsers
    removed it, and the auditor itself could be abused to leak data, so current advice (OWASP)
    is to send "0" or nothing. Reported, never graded."""
    name = "X-XSS-Protection"
    if value is None:
        return Result(name, Level.INFO, "not set (fine: modern browsers ignore it)")
    v = value.strip()
    if v == "0":
        return Result(name, Level.INFO, "0: legacy auditor disabled, as recommended", value)
    if v.startswith("1"):
        return Result(
            name, Level.INFO, "enables a legacy auditor; send 0 or remove it, and rely on CSP", value
        )
    return Result(name, Level.INFO, "unrecognised value, browsers ignore it", value)


def _permissions(value: str | None) -> Result:
    name = "Permissions-Policy"
    if value is None:
        return Result(name, Level.WARN, "missing: browser features are not restricted")
    return Result(name, Level.PASS, "present", value)


def _server_banner(headers: dict[str, str]) -> list[Result]:
    out = []
    for h in ("server", "x-powered-by"):
        v = headers.get(h)
        if v and any(c.isdigit() for c in v):
            out.append(Result(h.title(), Level.WARN, "exposes software version", v))
        elif v:
            out.append(Result(h.title(), Level.INFO, "present", v))
    return out


def check_headers(headers: dict[str, str]) -> list[Result]:
    """headers: response header names lowercased -> value."""
    results = [
        _hsts(headers.get("strict-transport-security")),
        _csp(headers),
        _x_content_type(headers.get("x-content-type-options")),
        _frame(headers),
        _referrer(headers.get("referrer-policy")),
        _permissions(headers.get("permissions-policy")),
        _coop(headers.get("cross-origin-opener-policy")),
        _corp(headers.get("cross-origin-resource-policy")),
        _xxss(headers.get("x-xss-protection")),
    ]
    results.extend(_server_banner(headers))
    return results


@dataclass
class Cookie:
    name: str
    secure: bool = False
    httponly: bool = False
    samesite: str | None = None
    attributes: dict[str, str] = field(default_factory=dict)


def parse_set_cookie(raw: str) -> Cookie:
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts and "=" in parts[0] else parts[0]
    c = Cookie(name=name)
    for attr in parts[1:]:
        key, _, val = attr.partition("=")
        low = key.strip().lower()
        if low == "secure":
            c.secure = True
        elif low == "httponly":
            c.httponly = True
        elif low == "samesite":
            c.samesite = val.strip()
    return c


def check_cookie(c: Cookie) -> list[Result]:
    out = []
    n = f"Cookie {c.name}"
    out.append(
        Result(
            f"{n}: Secure",
            Level.PASS if c.secure else Level.FAIL,
            "Secure set" if c.secure else "missing Secure: may be sent over HTTP",
        )
    )
    out.append(
        Result(
            f"{n}: HttpOnly",
            Level.PASS if c.httponly else Level.WARN,
            "HttpOnly set" if c.httponly else "missing HttpOnly: readable from JavaScript",
        )
    )
    if c.samesite is None:
        out.append(Result(f"{n}: SameSite", Level.WARN, "missing SameSite"))
    elif c.samesite.lower() == "none":
        out.append(Result(f"{n}: SameSite", Level.WARN, "SameSite=None", c.samesite))
    else:
        out.append(Result(f"{n}: SameSite", Level.PASS, c.samesite, c.samesite))
    return out

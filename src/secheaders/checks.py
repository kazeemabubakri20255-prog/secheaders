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


def _csp(value: str | None) -> Result:
    name = "Content-Security-Policy"
    if value is None:
        return Result(name, Level.FAIL, "missing: no policy restricting resource loading")
    lowered = value.lower()
    if "unsafe-inline" in lowered or "unsafe-eval" in lowered:
        return Result(name, Level.WARN, "present but allows unsafe-inline/unsafe-eval", value)
    return Result(name, Level.PASS, "present", value)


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
        _csp(headers.get("content-security-policy")),
        _x_content_type(headers.get("x-content-type-options")),
        _frame(headers),
        _referrer(headers.get("referrer-policy")),
        _permissions(headers.get("permissions-policy")),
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

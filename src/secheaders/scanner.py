"""Fetch a URL and collect its header and cookie results."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from .checks import Result, check_cookie, check_headers, grade, parse_set_cookie, score

USER_AGENT = "secheaders (security header audit)"


@dataclass(frozen=True)
class Report:
    url: str
    status: int
    results: list[Result]

    @property
    def score(self) -> int:
        return score(self.results)

    @property
    def grade(self) -> str:
        return grade(self.score)


class ScanError(RuntimeError):
    """The URL could not be fetched."""


def scan(url: str, *, client: httpx.Client | None = None, timeout: float = 10.0) -> Report:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    owns = client is None
    client = client or httpx.Client(timeout=timeout, follow_redirects=True)
    try:
        resp = client.get(url, headers={"User-Agent": USER_AGENT})
    except httpx.HTTPError as e:
        raise ScanError(f"could not fetch {url}: {e}") from e
    finally:
        if owns:
            client.close()

    headers = {k.lower(): v for k, v in resp.headers.items()}
    results = check_headers(headers)

    # httpx exposes repeated Set-Cookie headers via get_list / multi_items.
    raw_cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
    for raw in raw_cookies:
        results.extend(check_cookie(parse_set_cookie(raw)))

    return Report(url=str(resp.url), status=resp.status_code, results=results)

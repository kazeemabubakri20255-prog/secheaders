# secheaders

[![CI](https://github.com/kazeemabubakri20255-prog/secheaders/actions/workflows/ci.yml/badge.svg)](https://github.com/kazeemabubakri20255-prog/secheaders/actions/workflows/ci.yml)

**Try it in the browser: [secheaders.netlify.app](https://secheaders.netlify.app)**

A command-line tool that audits a website's **HTTP security headers** and **cookie flags**, grades the
result, and can fail a CI build when something is misconfigured.

It makes one GET request and reads only the response headers — no payloads, no crawling, nothing
destructive — so it's safe to point at any site you're responsible for.

## What it checks

| Check | Fails when |
|---|---|
| `Strict-Transport-Security` | missing, or `max-age` is 0 / under ~180 days (warn) |
| `Content-Security-Policy` | missing, or only `Report-Only`; warns when scripts are weakly restricted (see below) |
| `X-Content-Type-Options` | missing or not `nosniff` |
| Framing (`X-Frame-Options` or CSP `frame-ancestors`) | neither present |
| `Referrer-Policy` | missing or leaky (warn) |
| `Permissions-Policy` | missing (warn) |
| `Server` / `X-Powered-By` | exposes a software version (warn) |
| `Cross-Origin-Opener-Policy` / `Cross-Origin-Resource-Policy` | never: reported as `info`, because the right value depends on the site |
| `X-XSS-Protection` | never: reported as `info`. It's a legacy header; `0` or absent is recommended, `1` is flagged |
| Cookie `Secure` | missing on a `Set-Cookie` |
| Cookie `HttpOnly` / `SameSite` | missing (warn) |

Each result is `pass`, `warn`, `fail` or `info`. The score starts at 100 and loses 20 per fail and 7 per
warn, then maps to an A–F grade.

## How the CSP is graded

A policy is graded by what it lets **scripts** do, using `script-src` and `object-src` and falling back
to `default-src` the way browsers do. It warns when:

- inline scripts are allowed (`'unsafe-inline'` with no hash or nonce; browsers ignore
  `'unsafe-inline'` once a hash or nonce is present),
- `'unsafe-eval'` is allowed,
- scripts may load from any host (`*`, `https:`, `http:`, `data:`), unless `'strict-dynamic'` is set,
- there is no `script-src` or `default-src` at all,
- `object-src` is unrestricted.

`style-src 'unsafe-inline'` is reported but not penalised: inline CSS can't run code. A site with only
`Content-Security-Policy-Report-Only` fails, because that header reports violations without blocking
them. When a response carries several policies, a weakness counts only if every policy has it, since
a resource must pass all of them.

## Install

```bash
git clone https://github.com/kazeemabubakri20255-prog/secheaders
cd secheaders
pip install -e .
```

Requires Python 3.10+. The only dependency is `httpx`.

## Usage

```bash
secheaders example.com
```

A site with no security headers:

```text
https://example.com  [200]  score 6/100  grade F

  FAIL  Strict-Transport-Security              missing: browsers may use plain HTTP
  FAIL  Content-Security-Policy                missing: no policy restricting resource loading
  FAIL  X-Content-Type-Options                 missing: MIME sniffing is not disabled
  FAIL  X-Frame-Options / CSP frame-ancestors  missing: page can be framed (clickjacking)
  WARN  Referrer-Policy                        missing: default referrer behaviour applies
  WARN  Permissions-Policy                     missing: browser features are not restricted
  INFO  Cross-Origin-Opener-Policy             not set: pages this site opens can keep a reference to it
  INFO  Cross-Origin-Resource-Policy           not set: any site may embed this response
  INFO  Server                                 present

fail: 4  warn: 2  pass: 0  info: 3
```

A hardened site (this is the bundled demo server in `examples/`):

```text
score 93/100  grade A

  WARN  Server                                 exposes software version
  PASS  Strict-Transport-Security              max-age 63072000s
  PASS  Content-Security-Policy                scripts restricted
  PASS  X-Content-Type-Options                 nosniff
  PASS  X-Frame-Options / CSP frame-ancestors  controlled via CSP frame-ancestors
  PASS  Referrer-Policy                        no-referrer
  PASS  Permissions-Policy                     present
  PASS  Cookie session: Secure                 Secure set
  PASS  Cookie session: HttpOnly               HttpOnly set
  PASS  Cookie session: SameSite               Strict
  INFO  Cross-Origin-Opener-Policy             same-origin
  INFO  Cross-Origin-Resource-Policy           same-origin

fail: 0  warn: 1  pass: 9  info: 2
```

### Scanning many sites

Put one URL or hostname per line in a file (`#` starts a comment) and pass it with `--list`. Sites are
scanned a few at a time and ranked worst first, so the ones to fix are at the top:

```bash
secheaders --list sites.txt --csv results.csv
```

```text
  grade  score  site              fail  warn  worst problems
    F        6  shop.example.com     4     2  Strict-Transport-Security, Content-Security-Policy, +2 more
    F       46  api.example.com      2     2  Content-Security-Policy, X-Frame-Options / CSP frame-ancestors
    A      100  www.example.com      0     0  none
    -        -  old.example.com      -     -  could not fetch https://old.example.com: [Errno -2] Name or service not known

4 sites: 1 A, 2 F, 1 could not be scanned
```

`--csv` also writes one row per site (score, grade, the failing and warning checks, any error), ready to
open in Excel or Google Sheets. Cells that start with `=`, `+`, `-` or `@` are quoted, so a hostile entry in
the list can't run as a spreadsheet formula. `--json` gives every site's full results, and `--list -`
reads the list from standard input:

```bash
cat scope.txt | secheaders --list - --json > results.json
```

Only scan sites you're allowed to test. `--workers` (default 5, at most 20) sets how many are scanned at
once.

## Web version

**Live: [secheaders.netlify.app](https://secheaders.netlify.app)**

The same checks are available as a website: enter a URL and get the graded report in the browser,
with a shareable link (`/?url=example.com`) and a JSON copy.

![secheaders web interface showing a graded report for a deliberately weak demo response](docs/web-interface.png)

It's a static page plus one serverless function (`/api/scan`) on Netlify. Because the function fetches
URLs that visitors type in, it is an SSRF target by design, so every request goes through a guard
([`web/lib/guard.mjs`](web/lib/guard.mjs), [`web/lib/fetch.mjs`](web/lib/fetch.mjs)):

- **Scheme and port:** only `http`/`https` on ports 80 and 443; URLs with embedded credentials are refused.
- **Every resolved address is checked:** private networks, loopback, link-local (including the
  `169.254.169.254` cloud-metadata address), CGNAT, multicast and reserved ranges are blocked for IPv4
  and IPv6, including IPv4-mapped, NAT64 and 6to4 forms. A hostname is refused if *any* of its
  records is private.
- **The connection is pinned** to the address that was checked, so a second DNS answer can't
  redirect the socket (DNS rebinding).
- **Redirects are followed manually,** at most five, and each hop is validated from scratch.
- **Only headers are read;** the response body is never downloaded. Requests time out after 8 seconds.

The page treats everything from the scanned site as untrusted: values are rendered with
`textContent`, never as HTML. The site ships a strict CSP (`default-src 'none'`, no inline script or
style) and, checked by a test, grades **A** on its own audit.

The website and the CLI share test cases ([`tests/fixtures/cases.json`](tests/fixtures/cases.json)),
so both grade a site identically.

### Deploying your own copy

1. On [Netlify](https://app.netlify.com), choose **Add new site → Import an existing project** and pick this repository.
2. Leave the build settings empty: [`netlify.toml`](netlify.toml) already points Netlify at `web/public` and `web/functions`.
3. Deploy. Every push to `main` redeploys automatically.

To run it locally: `npx netlify-cli dev` from the repository root.

**Limits:** there's no per-visitor rate limiting beyond what the hosting platform provides, and the
scanner sees the site from the platform's network, which may differ from what a visitor in another
region gets.

## Options

| Flag | Default | |
|---|---|---|
| `--json` | | Output JSON instead of the table |
| `--timeout SECONDS` | `10` | Request timeout |
| `--fail-on {fail,warn,never}` | `fail` | Which level makes the exit status `1` |
| `--no-color` | | Disable coloured output |
| `--list FILE` | | Scan every site in `FILE` (`-` for stdin) and rank them |
| `--csv FILE` | | With `--list`: also write the results as CSV |
| `--workers N` | `5` | With `--list`: sites scanned at once (at most 20) |

Exit status: `0` nothing at the fail level, `1` findings present, `2` the site (or, with `--list`, any
site) could not be fetched.
That makes it a drop-in CI gate:

```yaml
- run: pip install secheaders
- run: secheaders https://staging.example.com --fail-on warn
```

## Try the demo

```bash
python examples/hardened_server.py &   # serves hardened headers on 127.0.0.1:8099
secheaders http://127.0.0.1:8099
```

## Notes and limits

- It checks one URL and follows redirects to the final response. It does not crawl.
- Header *presence and shape* are graded, not the full semantics of a CSP — a present CSP passes, but the
  tool doesn't evaluate whether the policy is tight enough for your app.
- A non-2xx status is still reported; some sites serve different headers on error pages.

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest
```

CI runs lint and the test suite on Python 3.10–3.13, and the web tests on Node 20:

```bash
node --test web/tests/*.test.mjs
```

## License

MIT

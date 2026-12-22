# Changelog

All notable changes to secheaders. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [semantic versioning](https://semver.org/). The CLI and the website share one
version, because they grade the same way.

## 0.4.0 - 2026-12-22

### Added

- `--list FILE` scans many sites at once (`-` reads the list from stdin; `#` comments and duplicates are
  skipped) and prints them ranked worst first, with each site's grade, score, failure and warning counts
  and its worst problems. Sites that can't be fetched are listed last with the reason.
- `--csv FILE` writes the same results as CSV. Cells starting with `=`, `+`, `-` or `@` are quoted so
  they can't run as spreadsheet formulas (CWE-1236).
- `--json` with `--list` gives every site's full results; `--workers` sets how many are scanned at once.

## 0.3.1 - 2026-12-18

### Added

- `X-XSS-Protection` is reported as an `info` result. Sending `1` (which turns on an XSS auditor only
  old browsers had, and which could itself be abused) is flagged with advice to send `0` or remove it.
  It never changes the score.

## 0.3.0 - 2026-12-12

### Added

- `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy` are reported as `info` results, in the
  CLI and on the website. They never change the score: whether a site should set them depends on
  whether it relies on popups or on being embedded by other sites.
- The bundled hardened demo server sends both headers.

## 0.2.0 - 2026-12-08

### Changed

- **The CSP check grades what scripts can do.** It reads the effective `script-src` and `object-src`
  (falling back to `default-src`) instead of looking for `unsafe-inline` anywhere in the header.
  - `style-src 'unsafe-inline'` no longer causes a warning.
  - `'unsafe-inline'` next to a hash or nonce no longer causes a warning, because browsers ignore it.
- Several CSP headers on one response are combined the way browsers combine them: a weakness counts
  only if every policy has it.

### Added

- Warnings for wildcard script sources (`*`, `https:`, `http:`, `data:`) without `'strict-dynamic'`,
  for policies with no `script-src` or `default-src`, and for unrestricted `object-src`.
- A response with only `Content-Security-Policy-Report-Only` fails the CSP check.
- Shared test cases check that the CLI and the website give the CSP the same level, not just the same
  score.

## 0.1.0 - 2026-12-03

### Added

- First release: CLI that grades security headers and cookie flags, with JSON output and CI exit codes,
  and a web version on Netlify with an SSRF-guarded scan function.

# Changelog

All notable changes to secheaders. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [semantic versioning](https://semver.org/). The CLI and the website share one
version, because they grade the same way.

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

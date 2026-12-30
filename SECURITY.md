# Security policy

## Reporting a vulnerability

Please report security problems privately: **Security → Report a vulnerability** on this repository, or
email kazeemabubakri20255@gmail.com. Don't open a public issue. You should hear back within a week.

Useful details: the version (`secheaders --version`), whether it's the CLI or the website, and steps to
reproduce.

## Scope

In scope:

- The CLI: for example a crafted response or redirect that makes it read local files, follow a request
  somewhere it shouldn't, or write outside the CSV path you gave it.
- The website and its Netlify function: for example using the checker to reach internal addresses (SSRF),
  script injection through a scanned site's headers, or a way around its rate limits.
- Wrong grades that would tell someone an unsafe header is safe.

Out of scope: weak headers on sites you scanned *with* secheaders. Tell those sites' owners.

## Using the tool responsibly

secheaders sends one ordinary `GET` per site. Even so, only bulk-scan sites you own or are allowed to
test.

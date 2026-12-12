"""A local server that returns a hardened set of security headers.

    python examples/hardened_server.py

Serves on 127.0.0.1:8099 so you can see what a clean secheaders run looks like:

    secheaders http://127.0.0.1:8099
"""

from http.server import BaseHTTPRequestHandler, HTTPServer

HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Set-Cookie": "session=abc; Secure; HttpOnly; SameSite=Strict",
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        for name, value in HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    print("hardened demo server on http://127.0.0.1:8099")
    HTTPServer(("127.0.0.1", 8099), Handler).serve_forever()

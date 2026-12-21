#!/usr/bin/env python3
"""Local static server for VaultKeys.

Usage:
    python scripts/serve.py            # http://127.0.0.1:8080
    python scripts/serve.py --port 9000
    python scripts/serve.py --no-browser

Browsers only expose the Web Crypto API (and service workers) on HTTPS or on
localhost, so use this server at http://localhost:8080 or http://127.0.0.1:8080
on your computer. For phones, host the same folder over HTTPS (GitHub Pages,
Netlify, Cloudflare Pages, etc.) — a plain http:// LAN address will not work.
"""

from __future__ import annotations

import argparse
import functools
import http.server
import socketserver
import sys
import threading
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
    ".wasm": "application/wasm",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
}


class Handler(http.server.SimpleHTTPRequestHandler):
    """Static handler with correct MIME types and dev-friendly no-cache headers."""

    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, **MIME_TYPES}

    def end_headers(self) -> None:  # noqa: N802 (stdlib naming)
        # Always revalidate while developing so updates show up immediately.
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        super().end_headers()

    def log_message(self, fmt: str, *args: object) -> None:
        sys.stderr.write("[VaultKeys] %s - %s\n" % (self.address_string(), fmt % args))


class ReusableTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve VaultKeys locally over HTTP on localhost.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Port (default: 8080)")
    parser.add_argument("--no-browser", action="store_true", help="Do not open a browser window")
    args = parser.parse_args()

    handler = functools.partial(Handler, directory=str(ROOT))

    try:
        server = ReusableTCPServer((args.host, args.port), handler)
    except OSError as exc:
        print(f"Could not start the server on {args.host}:{args.port}: {exc}", file=sys.stderr)
        print("Another program may be using that port. Try: python scripts/serve.py --port 8090", file=sys.stderr)
        return 1

    display_host = "localhost" if args.host in ("127.0.0.1", "0.0.0.0", "::1") else args.host
    url = f"http://{display_host}:{args.port}/"
    print("VaultKeys is running at:")
    print(f"  {url}")
    print("Press Ctrl+C to stop.")
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(
            "Note: browsers require HTTPS (or localhost) for encryption APIs. "
            "Use 127.0.0.1 on this computer, or host over HTTPS for other devices.",
            file=sys.stderr,
        )
    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping VaultKeys server.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

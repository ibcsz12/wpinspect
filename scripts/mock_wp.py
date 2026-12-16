#!/usr/bin/env python3
"""Tiny local WordPress-like HTTP server for smoke-testing wpaudit (localhost only)."""

from __future__ import annotations

import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOMEPAGE = """<!DOCTYPE html>
<html><head>
<meta name="generator" content="WordPress 6.4.2">
<link rel="stylesheet" href="/wp-content/themes/astra/style.css?ver=4.6.1">
<link rel="stylesheet" href="/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.3.1">
<script src="/wp-content/plugins/akismet/_inc/akismet.js?ver=5.1"></script>
</head><body>
<!-- WordPress 6.4.2 -->
<a href="/feed/">RSS</a>
</body></html>
"""

README = """<!DOCTYPE html><html><body>
<h1 id="logo">WordPress</h1>
<p>Version 6.4.2</p>
</body></html>
"""

FEED = """<?xml version="1.0"?><rss version="2.0"><channel>
<generator>https://wordpress.org/?v=6.4.2</generator>
<item><dc:creator><![CDATA[admin]]></dc:creator></item>
</channel></rss>
"""

CF7_README = """=== Contact Form 7 ===
Contributors: takayukister
Tags: contact form
Requires at least: 5.9
Tested up to: 6.4
Stable tag: 5.3.1

Just another contact form plugin.
"""

AKISMET_README = """=== Akismet Anti-spam: Spam Protection ===
Stable tag: 5.1
"""

ASTRA_STYLE = """/*
Theme Name: Astra
Version: 4.6.1
*/
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):  # noqa: A002
        return

    def _send(self, status: int, body: str, ctype: str = "text/html; charset=utf-8", extra: dict | None = None) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/", ""):
            return self._send(200, HOMEPAGE)
        if path == "/readme.html":
            return self._send(200, README)
        if path in ("/feed/", "/feed/rss2/"):
            return self._send(200, FEED, "application/rss+xml")
        if path == "/wp-json/":
            return self._send(
                200,
                '{"name":"Mock","description":"d","url":"http://127.0.0.1/","namespace":"wp/v2","routes":{"/wp/v2/users":{}}}',
                "application/json",
            )
        if path == "/wp-json/wp/v2/users":
            if "context=view" in self.path:
                return self._send(200, '[{"id":1,"name":"admin","slug":"admin"}]', "application/json")
            return self._send(200, '[{"id":1,"name":"admin","slug":"admin"}]', "application/json")
        if path == "/wp-content/plugins/contact-form-7/readme.txt":
            return self._send(200, CF7_README, "text/plain")
        if path == "/wp-content/plugins/akismet/readme.txt":
            return self._send(200, AKISMET_README, "text/plain")
        if path == "/wp-content/themes/astra/style.css":
            return self._send(200, ASTRA_STYLE, "text/css")
        if path == "/wp-login.php":
            return self._send(200, '<form id="loginform"><input name="log"><input name="pwd"><input id="wp-submit"></form>')
        if path == "/xmlrpc.php":
            return self._send(200, "XML-RPC server accepts POST requests only.")
        if path == "/wp-content/debug.log":
            return self._send(200, "[10-Jan-2024 10:00:00 UTC] PHP Warning: something\n")
        if path == "/wp-config.php.bak":
            return self._send(200, "<?php define('DB_NAME', 'wp'); define('DB_PASSWORD', 'secret'); ?>", "text/plain")
        return self._send(404, "<html><body>Not found</body></html>", "text/html")


def main() -> int:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    print(f"mock on http://127.0.0.1:{port}", flush=True)
    try:
        t.join()
    except KeyboardInterrupt:
        srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

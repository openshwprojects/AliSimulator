#!/usr/bin/env python3
"""Lightweight HTTP-to-HTTPS TLS 1.3 / TLS 1.2 gateway for the ALi S3811 browser.

The S3811's built-in BearSSL speaks TLS 1.0..1.2 natively on the box and handles
almost every website directly without a PC.  For the few servers that strictly
require TLS 1.3 or X.509 RSA-PSS signatures, start this gateway on a LAN machine:

    python tools/https_gateway.py --port 8088

and configure the S3811 browser in auto-fallback or explicit proxy mode:

    browser --proxy 192.168.0.213:8088 https://some-tls13-only-site.example/

Request format accepted from web_fetch.c:
    GET  /https://host/path?query HTTP/1.1
    POST /https://host/path HTTP/1.1
"""
from __future__ import annotations

import argparse
import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ssl
import sys
import urllib.error
import urllib.request
import zlib


class GatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write(f"[gateway] {self.address_string()} {fmt % args}\n")

    def _handle(self, method: str) -> None:
        raw_target = self.path.lstrip("/")
        if not (raw_target.startswith("http://") or raw_target.startswith("https://")):
            body = b"AliBrowser HTTPS Gateway: request /https://host/path\n"
            self.send_response(400)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(body)
            return

        req_body = None
        if method == "POST":
            cl = int(self.headers.get("Content-Length", "0") or "0")
            req_body = self.rfile.read(cl) if cl > 0 else b""

        headers = {
            "User-Agent": self.headers.get(
                "User-Agent",
                "Mozilla/5.0 (MIPS32; S3811) AppleWebKit/537.36 AliBrowser/1.0",
            ),
            "Accept": self.headers.get("Accept", "*/*"),
            "Accept-Language": self.headers.get("Accept-Language", "pl,en-US;q=0.9,en;q=0.8"),
            "Accept-Encoding": "gzip, deflate",
        }
        for h in ("Cookie", "Referer", "Content-Type"):
            if h in self.headers:
                headers[h] = self.headers[h]

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                return None

        ctx = ssl.create_default_context()
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), NoRedirect)
        req = urllib.request.Request(raw_target, data=req_body, headers=headers, method=method)

        status = 200
        resp_headers = {}
        payload = b""
        try:
            with opener.open(req, timeout=15) as resp:
                status = resp.status
                resp_headers = dict(resp.info().items())
                payload = resp.read(4 * 1024 * 1024)
        except urllib.error.HTTPError as e:
            status = e.code
            resp_headers = dict(e.headers.items()) if e.headers else {}
            try:
                payload = e.read(4 * 1024 * 1024)
            except Exception:
                payload = b""
        except Exception as e:
            err_body = f"Gateway upstream error: {e}\n".encode("utf-8", "replace")
            self.send_response(502)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(err_body)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(err_body)
            return

        enc = ""
        ctype = "text/html; charset=utf-8"
        location = None
        set_cookies = []
        for k, v in resp_headers.items():
            kl = k.lower()
            if kl == "content-encoding":
                enc = v.lower()
            elif kl == "content-type":
                ctype = v
            elif kl == "location":
                location = v
        if hasattr(resp_headers, "get_all"):
            set_cookies = resp_headers.get_all("Set-Cookie") or []

        if "gzip" in enc and payload:
            try:
                payload = gzip.decompress(payload)
            except Exception:
                pass
        elif "deflate" in enc and payload:
            try:
                payload = zlib.decompress(payload)
            except Exception:
                try:
                    payload = zlib.decompress(payload, -zlib.MAX_WBITS)
                except Exception:
                    pass

        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        if location:
            self.send_header("Location", location)
        for sc in set_cookies:
            self.send_header("Set-Cookie", sc)
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8088)
    args = parser.parse_args()
    srv = ThreadingHTTPServer((args.bind, args.port), GatewayHandler)
    print(f"HTTPS Gateway listening on {args.bind}:{args.port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

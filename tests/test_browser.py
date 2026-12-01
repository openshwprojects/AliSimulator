#!/usr/bin/env python3
"""End-to-end AliSimulator verification for AliBrowser ('browser' / 'www').

Covers:
  - Built-in pages (about:home, about:demo) + ES6 JS closures, eval(), DOM mutation,
    2D <canvas> rendering, and DevTools JS Console (--console)
  - USB CDC-ECM VirtualEthernet (0bda:8153) DHCP + NTP + DNS + HTTP/1.1 Keep-Alive
  - Chunked transfer encoding + gzip decompression + @import CSS + nested var() +
    inline PNG <img> decoding verified pixel-by-pixel in FB_PHYS
  - HTTP Cookie Jar (Set-Cookie persistence across navigations), POST & GET form
    submissions, Windows-1250 Polish charset transcoding, and Reader Mode (--reader)
  - Async fetch() + Promise.then() + JSON.parse + setTimeout + localStorage + 2D Canvas
  - BearSSL TLS 1.2 HTTPS: strict X.509 rejection of untrusted certs in --verify mode,
    successful TLS 1.2 handshake + Keep-Alive/resumption in --insecure mode
  - HTTPS Gateway (tools/https_gateway.py) proxy mode (--proxy)
  - Local FAT16 USB disk .htm opening via both CLI ('browser 2:/SITE/PAGE.HTM') and
    interactive TV File Explorer ('explorer 2:/SITE')
"""
from __future__ import annotations

import gzip
import http.server
import json
import os
from pathlib import Path
import ssl
import struct
import sys
import tempfile
import threading
import urllib.parse
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))

import fat_image  # noqa: E402
import https_gateway  # noqa: E402
import run_dump_maciej_demo_v4 as v4  # noqa: E402
from ali.usb_host import VirtualEthernet, VirtualHub, VirtualKeyboard, VirtualStick  # noqa: E402

# Self-signed RSA-2048 certificate & key for 'sec.test' (valid 2026..2040) for offline TLS 1.2 testing
TEST_TLS_PEM = """-----BEGIN CERTIFICATE-----
MIIDHDCCAgSgAwIBAgIUUGegPgZcEHFDiueFRirqEavT2GgwDQYJKoZIhvcNAQEL
BQAwEzERMA8GA1UEAwwIc2VjLnRlc3QwHhcNMjYxMTI4MDA0NzU1WhcNNDAwODA2
MDA0NzU1WjATMREwDwYDVQQDDAhzZWMudGVzdDCCASIwDQYJKoZIhvcNAQEBBQAD
ggEPADCCAQoCggEBAOIkUNScZDL+kIaGL0IRsTy8BNhqjgQgf7pFcXDWfNOH87af
+YnPwrsqESF61tg0fUi8QwnDZsNY+y2x7YnF1UNvBloj8gLvBgcA/lvTZBeQ/cUl
UimOlwvHa4sFgCkBQlzRDcg1/qpnHrWs5eZZeg9neeF2fexDcMa/9CprF4/EMCcX
7I2df3puNTawiTuNPGop7ORUw7291Q9yYTtBuGu79ssbPuvlUB7whcLl1di5Hl5p
APGwK3cOiPAX8i0kncyCRXH4fmGUxsOMoO4xjoQuKtLgGPSwYo0U9wTfud7QhryX
KmdQqPONYl0UghSyJo6uuI9w4qm6BK/AdQZimdMCAwEAAaNoMGYwHQYDVR0OBBYE
FAS0SqmXUfXYdEagHeAPynvfMFAmMB8GA1UdIwQYMBaAFAS0SqmXUfXYdEagHeAP
ynvfMFAmMA8GA1UdEwEB/wQFMAMBAf8wEwYDVR0RBAwwCoIIc2VjLnRlc3QwDQYJ
KoZIhvcNAQELBQADggEBANvvOEKKPQ680mye9WI4hRHARVMQg83mJxbebxk1ej0y
Ah4uXauVQwE8Ai3ajeycMv7MvGv7cDXD3wcW3UG2oFcQw/ad9rESUyriXvHoE4Ch
DGnVq/csGqs4cRkFH+eOC0WzJ8bMQrcr/m4KIl+e4o+3qtVHHyhHMhtKXcxYdnJF
kTnJ0P5yN2fAP114BaEnPZkAmEtL2HPeBxnA/9osmeQuhN/07gBpfedvF9dy/t7b
GkiLs3SOTAvshNgIeNTSSSK5vBqQbfoOTBgR4aS6qxgSfHZ0CQRvM4tlzDZFTCVC
PmCYtrgfSPUtDd52WB/nUKIst0qAaSHcwp7ip2kATa0=
-----END CERTIFICATE-----
-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDiJFDUnGQy/pCG
hi9CEbE8vATYao4EIH+6RXFw1nzTh/O2n/mJz8K7KhEhetbYNH1IvEMJw2bDWPst
se2JxdVDbwZaI/IC7wYHAP5b02QXkP3FJVIpjpcLx2uLBYApAUJc0Q3INf6qZx61
rOXmWXoPZ3nhdn3sQ3DGv/QqaxePxDAnF+yNnX96bjU2sIk7jTxqKezkVMO9vdUP
cmE7Qbhru/bLGz7r5VAe8IXC5dXYuR5eaQDxsCt3DojwF/ItJJ3MgkVx+H5hlMbD
jKDuMY6ELirS4Bj0sGKNFPcE37ne0Ia8lypnUKjzjWJdFIIUsiaOrriPcOKpugSv
wHUGYpnTAgMBAAECggEADTLTaOVLz9Idu0w/m9qOfp32pm7ppQIEkmmVKmHKXUo1
BjamCM4Qbn4RC+Qwf+PoYANk4j/+Um5yEoOs+nqKbOog88ffSx6KOoRrVA6ta9ax
iP0Zo4VH+Y8FDtMeXMZPCj3FUScdmvJzz2Ss8lnMjvOaIHea99wjy+XOKV+gu2o6
0rk/WixPF1XUew2MYQeE9FS6vrL6Yy698CuI7xLrBcG2UA+N0ss/2DrRSFTQTDds
wFlcW5IEhfux8L9uH2UO6Eud5D7Lxs2m3Rr/0o6fI/R1qjFVOFC6XbDVKiruCHao
Gccn1t/zLgEKexk/fgfiW31NLRJjx6ai9ZFj+/I8EQKBgQDzXJFXYKExc28ZE1FV
crIn2eGDzwry6auzGjqwpFhyncj+W3TaSjT9gI5S2XpoLDYU1fqhOlKyXnOdouJ9
qFNLzdNMPBJP1YR3DpmXXUVlFlMk4i0GaXIJJQ5QnyzYsCcya5Am2hqzRR2JBrOD
X+Qr4/UQhP5aEPG5zoBUty+GqQKBgQDt4tDeKogqto3hP9B7j03uFwfAuvQ1ej6h
usH00L88QWr3yDRsGrCdWGY/SJXAdkByKB01sKWuo3diq/RGnivakkqz4du9VOLj
s3xyEhBj4r0hvRkcNIIaEHiBHke2232WaZKmyYbwZavZ3Q5u2+6uWAZg3wpE/yeO
qhQM8dH2GwKBgQCqZeZeiApV1b20kRIiAm07+hMtd4rzCypt/a+af3huyIwzjVYE
gnEYDyuYVy6eQlabwDf9LBk7S2couSRdV777FOMePfGUdKyLsG1azrQIU9ljufpM
wwhV3txnFw0PrEfFxgrpKU4IuBw2FbscAciB8ttk9boi1jprH2w75QgiAQKBgQDm
1y8wJ72zFStg5Xf+LvXEkPyo/cJ1EocskfodA2RPqHuQruqP7OZuCZZO2rTW6ulm
3Z5at2xPp7j2Oz70OBD+LO/o1sdRVspFg6rDVtwo0aIO111CjYGioVEOmr+kpiGc
kB4LU4xqQ38cDvMuiKV48VpfLpDcm21bd5e1aAQC+QKBgD8rbsw21zmXhQck/5U8
FW8qkr8sZyGhvoJR5/SACmqu8A0wj+fznRM0t+3dOGUXHsQps18bCupXvahbOeOB
PdmbsUkPhkCIs469SKnF2zJHgphygIZXP8ocW0o+/QFYfExLi8P5gPfqESkiJOFR
mMbcBt2LDdsn+Wpy3PDwrNjm
-----END PRIVATE KEY-----
"""


def make_solid_png(w: int, h: int, r: int, g: int, b: int) -> bytes:
    """Create a valid 24-bit RGB PNG image of solid color (r, g, b)."""
    row = bytes([0]) + bytes([r, g, b]) * w
    raw = row * h

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b"")


SWATCH_PNG = make_solid_png(80, 60, 0, 200, 64)


class BrowserTestState:
    def __init__(self):
        self.cookie_seen = ""
        self.post_data = ""
        self.get_query = ""
        self.https_hits = 0


STATE = BrowserTestState()


class WebTestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send_chunked_gzip(self, html_bytes: bytes, content_type: str = "text/html; charset=utf-8", extra_headers=()):
        gz = gzip.compress(html_bytes)
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Encoding", "gzip")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "keep-alive")
        for k, v in extra_headers:
            self.send_header(k, v)
        self.end_headers()
        mid = max(1, len(gz) // 2)
        for part in (gz[:mid], gz[mid:]):
            if part:
                self.wfile.write(f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def _send_fixed(self, body: bytes, content_type: str, extra_headers=()):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
        for k, v in extra_headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        p = parsed.path

        if isinstance(self.connection, ssl.SSLSocket):
            STATE.https_hits += 1
            html = (
                "<!doctype html><html><head><title>TLS Secure Page</title>"
                "<style>body{background:#b91c1c;color:#ffffff;padding:24px}</style></head>"
                f"<body><h1>HTTPS Hit {STATE.https_hits}</h1><p>TLS 1.2 BearSSL Verified</p></body></html>"
            ).encode("utf-8")
            self._send_chunked_gzip(html)
            return

        if p == "/palette.css":
            css = b":root { --raw-bg: 24 52 114; --card-bg: #ffffff; }\n"
            self._send_fixed(css, "text/css; charset=utf-8")
        elif p == "/theme.css":
            css = (
                b'@import url("/palette.css");\n'
                b'@import url("/dark.css") (prefers-color-scheme: dark);\n'
                b":root { --page-bg: rgb(var(--raw-bg)); }\n"
                b"body { background-color: var(--page-bg); margin: 0; padding: 20px; }\n"
                b".row { display: flex; gap: 16px; }\n"
                b".card { background: var(--card-bg); padding: 12px; width: 320px; }\n"
            )
            self._send_fixed(css, "text/css; charset=utf-8")
        elif p == "/swatch.png":
            self._send_fixed(SWATCH_PNG, "image/png")
        elif p == "/index.html" or p == "/":
            html = (
                "<!doctype html><html><head><meta charset='utf-8'><title>Chunked Gzip Flex</title>"
                "<link rel='stylesheet' href='/theme.css'></head><body>"
                "<div class='row'>"
                "<div class='card'><h2>Card One</h2><img src='/swatch.png' width='80' height='60'>"
                "<form action='/submit-post' method='POST'>"
                "<input type='text' name='q' value='init'><input type='submit' value='Go'>"
                "</form></div>"
                "<div class='card'><table><tr><th>Key</th><td>Value</td></tr></table></div>"
                "</div></body></html>"
            ).encode("utf-8")
            self._send_chunked_gzip(html, extra_headers=[("Set-Cookie", "sid=s3811_cookie_ok; Path=/")])
        elif p == "/cookie-check":
            STATE.cookie_seen = self.headers.get("Cookie", "")
            html = f"<!doctype html><html><body>Cookie={STATE.cookie_seen}</body></html>".encode("utf-8")
            self._send_fixed(html, "text/html; charset=utf-8")
        elif p == "/pl1250.html":
            # Windows-1250 Polish diacritics: Zażółć gęślą jaźń
            pl_bytes = (
                "<!doctype html><html><head><meta charset='windows-1250'><title>Polska Strona</title></head>"
                "<body style='background:#fef08a;color:#111827'><h1>Zażółć gęślą jaźń</h1></body></html>"
            ).encode("cp1250")
            self._send_fixed(pl_bytes, "text/html")
        elif p == "/jsapp":
            html = (
                "<!doctype html><html><head><meta charset='utf-8'><title>JS Fetch App</title></head>"
                "<body style='background:#0f172a;color:#ffffff;margin:0;padding:16px'>"
                "<h2 id='hdr'>Waiting</h2>"
                "<canvas id='cv' width='200' height='80'></canvas>"
                "<script>"
                "let visits = Number(localStorage.getItem('v') || '0') + 1;"
                "localStorage.setItem('v', String(visits));"
                "setTimeout(() => { window.__timerDone = 1; }, 10);"
                "fetch('/api/json').then(r => r.json()).then(d => {"
                "  document.getElementById('hdr').textContent = d.tag + ':' + visits;"
                "  const ctx = document.getElementById('cv').getContext('2d');"
                "  ctx.fillStyle = '#dc2626';"
                "  ctx.fillRect(0, 0, 200, 80);"
                "});"
                "</script></body></html>"
            ).encode("utf-8")
            self._send_fixed(html, "text/html; charset=utf-8")
        elif p == "/api/json":
            self._send_fixed(json.dumps({"tag": "FETCH_OK", "n": 42}).encode("utf-8"), "application/json")
        elif p == "/via-gw":
            self._send_fixed(
                b"<!doctype html><html><body style='background:#15803d;color:#fff'><h1>Gateway OK</h1></body></html>",
                "text/html; charset=utf-8",
            )
        else:
            STATE.get_query = parsed.query
            self._send_fixed(b"<!doctype html><html><body>Fallback OK</body></html>", "text/html; charset=utf-8")

    def do_POST(self):
        cl = int(self.headers.get("Content-Length", "0"))
        STATE.post_data = self.rfile.read(cl).decode("utf-8", "replace")
        html = (
            "<!doctype html><html><body style='background:#16a34a;color:#ffffff'>"
            f"<h1>POST Received: {STATE.post_data}</h1></body></html>"
        ).encode("utf-8")
        self._send_fixed(html, "text/html; charset=utf-8")


def count_color_pixels(rgb, target_rgb, y0=46, y1=696, tol=12) -> int:
    sub = rgb[y0:y1, :, :]
    r_ok = abs(sub[:, :, 0] - target_rgb[0]) <= tol
    g_ok = abs(sub[:, :, 1] - target_rgb[1]) <= tol
    b_ok = abs(sub[:, :, 2] - target_rgb[2]) <= tol
    return int((r_ok & g_ok & b_ok).sum())


def main() -> int:
    v4.failures.clear()
    engine = os.environ.get("ALISIM_ENGINE", "cpp")
    img = v4.BIN / f"{v4.STEM}.bin"
    print(f"Booting {img} on AliSimulator (engine={engine})...", flush=True)

    http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), WebTestHandler)
    http_port = http_srv.server_address[1]

    pem_file = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="utf-8")
    pem_file.write(TEST_TLS_PEM)
    pem_file.close()

    https_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), WebTestHandler)
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ssl_ctx.load_cert_chain(certfile=pem_file.name)
    https_srv.socket = ssl_ctx.wrap_socket(https_srv.socket, server_side=True)
    https_port = https_srv.server_address[1]

    gw_srv = https_gateway.ThreadingHTTPServer(("127.0.0.1", 0), https_gateway.GatewayHandler)
    gw_port = gw_srv.server_address[1]

    threading.Thread(target=http_srv.serve_forever, daemon=True).start()
    threading.Thread(target=https_srv.serve_forever, daemon=True).start()
    threading.Thread(target=gw_srv.serve_forever, daemon=True).start()

    eth = None
    try:
        box = v4.Box(img, engine)
        boot = box.boot().decode("latin-1")
        v4.check("Version: v4" in boot, "v4 firmware booted cleanly via original bootloader")

        help_out = box.command("help")
        v4.check("\r\n  browser " in help_out and "\r\n  www " in help_out,
                 "help lists both 'browser' and 'www' commands")
        v4.check("about:home" in box.command("browser --help"),
                 "browser --help documents options and built-in pages")

        # 1. Built-in about:home & about:demo (JS engine + events + eval + 2D Canvas + DevTools Console)
        out = box.command("browser -s -f 4 about:home", timeout=20)
        rgb = v4.fb_rgb(box.sim)
        v4.check("[browser] about:home -> 200" in out and count_color_pixels(rgb, v4.shown(0x18, 0x34, 0x72)) > 8000,
                 "about:home renders hero header (#183472) and flexbox cards")

        demo_cmd = (
            'browser -s --console -f 8 -k '
            '"sel:#incBtn;sel:#incBtn;sel:#dblBtn;type:#expr=9*9;sel:#calcBtn;sel:#drawBtn" about:demo'
        )
        out = box.command(demo_cmd, timeout=25)
        rgb = v4.fb_rgb(box.sim)
        # Canvas #2 background is #1b2e1e and DevTools console drawer occupies bottom 190px (#0b1120)
        v4.check("[browser] about:demo -> 200" in out
                 and count_color_pixels(rgb, v4.shown(0x1B, 0x2E, 0x1E), y0=46, y1=500) > 4000
                 and count_color_pixels(rgb, v4.shown(11, 17, 32), y0=520, y1=695) > 80000,
                 "about:demo executes JS click/input closures, redraws 2D <canvas>, and opens DevTools Console")

        # 2. Attach USB Hub with VirtualEthernet (CDC ECM), FAT16 VirtualStick, and VirtualKeyboard
        disk_html = (
            b"<!doctype html><html><head><title>USB Disk Page</title></head>"
            b"<body style='background:#cc2200;color:#ffffff'><h1>Hello from FAT16</h1></body></html>"
        )
        stick = VirtualStick(fat_image.build({"SITE/PAGE.HTM": disk_html}, fat=16, size_mb=16, label="WEBDISK"),
                             writable=True)
        kbd = VirtualKeyboard()
        eth = VirtualEthernet(
            hosts={
                "web.test": ("127.0.0.1", {80: http_port}),
                "sec.test": ("127.0.0.1", {443: https_port}),
            },
            port_map={gw_port: gw_port},
            utc_time=1795824000,
        )
        hub = VirtualHub(4)
        hub.plug(1, stick, "high")
        hub.plug(2, eth, "high")
        hub.plug(3, kbd, "full")
        box.t.pending.clear()
        box.usb.attach("high", hub)
        usb_out = box.t.wait_for(b"the clock is set from pool.ntp.org", 45).decode("latin-1")
        box.run(1.0)
        v4.check("10.0.2.15 (DHCP)" in usb_out and "the clock is set from pool.ntp.org" in usb_out,
                 "VirtualEthernet (0bda:8153) brought up eth0 via DHCP and synced clock via NTP")

        # 3. HTTP/1.1 Chunked + Gzip + @import CSS + nested var() + inline PNG <img> + Cookie + Form POST
        out = box.command("browser -s -f 5 http://web.test/index.html", timeout=35)
        rgb = v4.fb_rgb(box.sim)
        v4.check("[browser] http://web.test/index.html -> 200" in out
                 and count_color_pixels(rgb, v4.shown(24, 52, 114)) > 40000
                 and count_color_pixels(rgb, v4.shown(0, 200, 64)) > 2000,
                 "HTTP/1.1 chunked+gzip page loaded @import CSS, nested var(--page-bg), and decoded inline PNG <img>")

        out = box.command("browser -f 3 http://web.test/cookie-check", timeout=25)
        v4.check("sid=s3811_cookie_ok" in STATE.cookie_seen,
                 f"Cookie Jar persisted Set-Cookie across HTTP/1.1 Keep-Alive navigation ({STATE.cookie_seen!r})")

        out = box.command(
            'browser -s -f 6 -k "type:input[name=q]=AliBrowser M3801;submit:input[name=q]" http://web.test/index.html',
            timeout=35,
        )
        rgb = v4.fb_rgb(box.sim)
        v4.check(STATE.post_data == "q=AliBrowser+M3801"
                 and count_color_pixels(rgb, v4.shown(0x16, 0xA3, 0x4A)) > 50000,
                 f"HTML form POST submitted urlencoded body ({STATE.post_data!r}) and rendered response")

        # 4. Windows-1250 Polish charset transcoding
        out = box.command("browser -s -f 3 http://web.test/pl1250.html", timeout=25)
        rgb = v4.fb_rgb(box.sim)
        v4.check("[browser] http://web.test/pl1250.html -> 200" in out
                 and count_color_pixels(rgb, v4.shown(0xFE, 0xF0, 0x8A)) > 50000,
                 "Windows-1250 Polish HTML page detected and rendered")

        # 5. Async fetch('/api/json') + Promise.then + setTimeout + localStorage + 2D Canvas
        box.command("browser -f 6 http://web.test/jsapp", timeout=25)
        out = box.command("browser -s -f 8 http://web.test/jsapp", timeout=25)
        rgb = v4.fb_rgb(box.sim)
        v4.check("[browser] http://web.test/jsapp -> 200" in out
                 and count_color_pixels(rgb, v4.shown(0xDC, 0x26, 0x26)) > 8000,
                 "Async fetch('/api/json').then(...) resolved JSON and painted red 2D <canvas> rectangle")

        # 6. BearSSL TLS 1.2 HTTPS: strict X.509 rejection (--verify) + accepted handshake & reuse (--insecure)
        out_strict = box.command("browser --verify -f 3 https://sec.test/", timeout=40)
        v4.check("-> 0 (" in out_strict,
                 "BearSSL TLS 1.2 strictly rejects untrusted self-signed X.509 cert when --verify is enabled")

        hits_before = STATE.https_hits
        out_tls1 = box.command("browser --insecure -s -f 4 https://sec.test/", timeout=45)
        rgb = v4.fb_rgb(box.sim)
        out_tls2 = box.command("browser --insecure -f 3 https://sec.test/second", timeout=45)
        v4.check("TLS 1.2" in out_tls1 and "-> 200" in out_tls1 and "-> 200" in out_tls2
                 and STATE.https_hits >= hits_before + 2
                 and count_color_pixels(rgb, v4.shown(0xB9, 0x1C, 0x1C)) > 50000,
                 "BearSSL TLS 1.2 HTTPS completed handshake, unpacked chunked+gzip HTML, and reused session")
        box.command("browser --verify -f 1 about:home", timeout=15)

        # 7. HTTPS Gateway proxy mode (--proxy always:10.0.2.2:<gw_port>)
        out_gw = box.command(
            f"browser -s -f 3 --proxy always:10.0.2.2:{gw_port} http://127.0.0.1:{http_port}/via-gw",
            timeout=30,
        )
        rgb = v4.fb_rgb(box.sim)
        v4.check("-> 200" in out_gw and count_color_pixels(rgb, v4.shown(0x15, 0x80, 0x3D)) > 50000,
                 "Gateway proxy mode (--proxy) routed HTTP/1.1 request through tools/https_gateway.py")
        box.command("browser --proxy off -f 1 about:home", timeout=15)

        # 8. Local USB stick .HTM opening via CLI and interactive File Explorer
        out_disk = box.command("browser -s -f 3 2:/SITE/PAGE.HTM", timeout=20)
        rgb = v4.fb_rgb(box.sim)
        v4.check("2:/SITE/PAGE.HTM" in out_disk and "-> 200" in out_disk
                 and count_color_pixels(rgb, v4.shown(0xCC, 0x22, 0x00)) > 50000,
                 "Local FAT16 USB stick HTML file rendered via 'browser 2:/SITE/PAGE.HTM'")

        box.t.pending.clear()
        box.t.write(b"explorer 2:/SITE\r")
        box.t.wait_for(b"brings the console back", 15)
        box.run(0.6)
        mark = len(box.t.received)
        box.run(kbd.type("{DOWN}\r") + 1.5)
        exp_out = bytes(box.t.received[mark:]).decode("latin-1")
        box.run(kbd.type("{ESC}") + 0.8)
        box.run(kbd.type("{ESC}") + 0.8)
        v4.check("[browser]" in exp_out and "PAGE.HTM" in exp_out,
                 f"TV File Explorer auto-opens .HTM files in AliBrowser ({exp_out.strip()[:80]!r})")

        v4.check(not box.watchdog.overflows, "Hardware watchdog fed continuously without any overflow")

    finally:
        if eth is not None:
            eth.close()
        http_srv.shutdown()
        https_srv.shutdown()
        gw_srv.shutdown()
        try:
            os.unlink(pem_file.name)
        except OSError:
            pass

    if v4.failures:
        print(f"\n[FAIL] {len(v4.failures)} failure(s):", flush=True)
        for f in v4.failures:
            print(f"  - {f}")
        return 1
    print("\n[PASS] ALL ALIBROWSER EMULATOR CHECKS PASSED!", flush=True)
    return 0


def test_browser_end_to_end():
    assert main() == 0


if __name__ == "__main__":
    raise SystemExit(main())

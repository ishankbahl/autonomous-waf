# A small made-up shop on this PC only, which records the TLS fingerprint (JA4) of each visitor (2026-12-27)
import hashlib
import http.server
import json
import pathlib
import socket
import ssl
import struct
import sys
import threading
import time

NAMES = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}


def grease(n):
    return n & 0x0F0F == 0x0A0A and n >> 8 == n & 0xFF


def ja4(hello):
    """JA4 as FoxIO describes it, from the first TLS record of a connection."""
    at = 5 + 4
    version = struct.unpack_from(">H", hello, at)[0]
    at += 2 + 32
    at += 1 + hello[at]
    size = struct.unpack_from(">H", hello, at)[0]
    ciphers = [c for (c,) in struct.iter_unpack(">H", hello[at + 2:at + 2 + size]) if not grease(c)]
    at += 2 + size
    at += 1 + hello[at]
    end = at + 2 + struct.unpack_from(">H", hello, at)[0]
    at += 2
    kinds, alpn, signs, named = [], "00", [], "i"
    while at < end:
        kind, size = struct.unpack_from(">HH", hello, at)
        body = hello[at + 4:at + 4 + size]
        at += 4 + size
        if grease(kind):
            continue
        kinds.append(kind)
        if kind == 0:
            named = "d"
        elif kind == 16 and len(body) > 3:
            first = body[3:3 + body[2]]
            ends = chr(first[0]) + chr(first[-1])
            alpn = ends if ends.isalnum() and ends.isascii() else first.hex()[0] + first.hex()[-1]
        elif kind == 13:
            signs = [f"{s:04x}" for (s,) in struct.iter_unpack(">H", body[2:]) if not grease(s)]
        elif kind == 43:
            version = max(v for (v,) in struct.iter_unpack(">H", body[1:]) if not grease(v))
    def short(text):
        return hashlib.sha256(text.encode()).hexdigest()[:12] if text else "0" * 12
    rest = ",".join(f"{k:04x}" for k in sorted(kinds) if k not in (0, 16))
    return (f"t{NAMES.get(version, '00')}{named}{min(len(ciphers), 99):02d}{min(len(kinds), 99):02d}{alpn}_"
            f"{short(','.join(f'{c:04x}' for c in sorted(ciphers)))}_{short(rest + ('_' + ','.join(signs) if signs else ''))}")


def first_record(sock):
    """Look at the whole first message without taking it from the connection."""
    sock.settimeout(10)
    until = time.monotonic() + 10
    while time.monotonic() < until:
        seen = sock.recv(16384 + 5, socket.MSG_PEEK)
        if not seen or seen[0] != 0x16:
            return b""
        if len(seen) >= 5 and len(seen) >= 5 + struct.unpack_from(">H", seen, 3)[0]:
            return seen
        time.sleep(0.01)
    return b""


class Page(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 20

    def answer(self):
        size = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(min(size, 65536))
        path = self.path.partition("?")[0]
        known = path in ("/", "/search", "/cart", "/login", "/style.css", "/api/feed", "/health")
        item = path.removeprefix("/products/")
        status = 200 if known or (item != path and item.isdigit() and int(item) <= 300) else 404
        links = "".join(f'<li><a href="/products/{n}">Product {n}</a></li>' for n in range(1, 21))
        body = f'<!doctype html><title>Shop</title><link rel="stylesheet" href="/style.css"><h1>Made-up shop</h1><ul>{links}</ul>'.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/css" if path == "/style.css" else "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        row = {"at": time.time(), "ja4": self.connection.ja4, "ua": self.headers.get("User-Agent"), "method": self.command,
               "path": path, "status": status, "headers": list(self.headers.keys())}
        with self.server.lock, self.server.out.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")

    do_GET = do_HEAD = do_POST = answer

    def log_message(self, *_):
        pass


class Tls(ssl.SSLSocket):
    ja4 = None


class Shop(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def finish_request(self, request, client_address):
        hello = first_record(request)
        if not hello:
            return
        with self.context.wrap_socket(request, server_side=True) as s:
            s.ja4 = ja4(hello)
            self.RequestHandlerClass(s, client_address, self)

    def handle_error(self, request, client_address):
        print("connection ended early:", type(sys.exception()).__name__, flush=True)


def open_shop(cert, key, out, port=8443):
    shop = Shop(("127.0.0.1", port), Page)
    shop.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    shop.context.sslsocket_class = Tls
    shop.context.load_cert_chain(cert, key)
    shop.context.set_alpn_protocols(["http/1.1"])
    shop.out, shop.lock = pathlib.Path(out), threading.Lock()
    return shop


if __name__ == "__main__":
    open_shop(*sys.argv[1:4]).serve_forever()

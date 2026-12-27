# -*- coding: utf-8 -*-
"""纯标准库 SOCKS5 代理隧道测试（吸收 niyou v2.6.1 · 574c901 / #99）。

覆盖：
  - socks5:// / socks5h:// URL 解析（无密、带密、URL 解码、IPv6、默认端口、异常）
  - 无密与账号密码鉴权的端到端 HTTP 隧道
  - 域名远程解析（ATYP=0x03）
  - 鉴权失败与 CONNECT REP!=0x00 经 urllib 表现为 URLError（不吞错）
  - 网关真实出站入口 raccoon_client._opener 已走 SOCKS5
"""

import os
import select
import socket
import struct
import sys
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

gw, rc, raccoon_settings = H.modules()
import raccoon_socks5  # noqa: E402


class _OkHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        body = ("ok:" + self.path).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _recv_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("eof")
        buf.extend(chunk)
    return bytes(buf)


def _relay(a, b):
    try:
        while True:
            r, _, _ = select.select([a, b], [], [], 5.0)
            if not r:
                continue
            for src in r:
                data = src.recv(4096)
                if not data:
                    return
                dst = b if src is a else a
                dst.sendall(data)
    except Exception:  # noqa: BLE001
        pass
    finally:
        for s in (a, b):
            try:
                s.close()
            except Exception:  # noqa: BLE001
                pass


class _MockSocks5Server(object):
    def __init__(self, target_host, target_port, auth=None, fail_rep=0):
        self.target_host = target_host
        self.target_port = target_port
        self.auth = auth
        self.fail_rep = fail_rep
        self.seen_connects = []
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(32)
        self._srv.settimeout(0.05)
        self.port = self._srv.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                client, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client):
        upstream = None
        try:
            ver, nmethods = _recv_exact(client, 2)
            methods = _recv_exact(client, nmethods)
            if ver != 5:
                client.close()
                return
            if self.auth is not None:
                if 2 not in methods:
                    client.sendall(b"\x05\xff")
                    client.close()
                    return
                client.sendall(b"\x05\x02")
                aver, ulen = _recv_exact(client, 2)
                user = _recv_exact(client, ulen).decode("utf-8", "replace")
                plen = _recv_exact(client, 1)[0]
                pw = _recv_exact(client, plen).decode("utf-8", "replace")
                if aver != 1 or (user, pw) != self.auth:
                    client.sendall(b"\x01\x01")
                    client.close()
                    return
                client.sendall(b"\x01\x00")
            else:
                client.sendall(b"\x05\x00")

            rver, cmd, _rsv, atyp = _recv_exact(client, 4)
            if rver != 5 or cmd != 1:
                client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                client.close()
                return
            if atyp == 1:
                dest = socket.inet_ntop(socket.AF_INET, _recv_exact(client, 4))
            elif atyp == 3:
                dlen = _recv_exact(client, 1)[0]
                dest = _recv_exact(client, dlen).decode("ascii", "replace")
            elif atyp == 4:
                dest = socket.inet_ntop(socket.AF_INET6, _recv_exact(client, 16))
            else:
                client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                client.close()
                return
            dport = struct.unpack("!H", _recv_exact(client, 2))[0]
            self.seen_connects.append((atyp, dest, dport))
            if self.fail_rep:
                client.sendall(bytes((0x05, self.fail_rep, 0x00, 0x01)) + b"\x00" * 6)
                client.close()
                return
            upstream = socket.create_connection((self.target_host, self.target_port), timeout=5.0)
            client.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            _relay(client, upstream)
        except Exception:  # noqa: BLE001
            for s in (client, upstream):
                if s is not None:
                    try:
                        s.close()
                    except Exception:  # noqa: BLE001
                        pass

    def close(self):
        self._stop.set()
        try:
            self._srv.close()
        except Exception:  # noqa: BLE001
            pass
        self._thread.join(timeout=2.0)


class Socks5ProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.http_srv = ThreadingHTTPServer(("127.0.0.1", 0), _OkHandler)
        cls.http_port = cls.http_srv.server_address[1]
        threading.Thread(target=cls.http_srv.serve_forever, daemon=True,
                         kwargs={"poll_interval": 0.01}).start()

    @classmethod
    def tearDownClass(cls):
        cls.http_srv.shutdown()
        cls.http_srv.server_close()

    def test_parse_and_normalize_urls(self):
        self.assertIsNone(raccoon_socks5.parse_socks5_url("http://127.0.0.1:8080"))
        self.assertIsNone(raccoon_socks5.parse_socks5_url(""))

        p1 = raccoon_socks5.parse_socks5_url("socks5://127.0.0.1")
        self.assertEqual(p1, {"scheme": "socks5", "host": "127.0.0.1", "port": 1080,
                              "user": "", "password": ""})

        p2 = raccoon_socks5.parse_socks5_url("SOCKS5H://alice:p%40ss%3A1@proxy.example:10808/")
        self.assertEqual(p2, {"scheme": "socks5h", "host": "proxy.example", "port": 10808,
                              "user": "alice", "password": "p@ss:1"})

        p3 = raccoon_socks5.parse_socks5_url("socks5://[::1]:9050")
        self.assertEqual(p3["host"], "::1")
        self.assertEqual(p3["port"], 9050)

        with self.assertRaises(raccoon_socks5.Socks5Error):
            raccoon_socks5.parse_socks5_url("socks5://127.0.0.1:notaport")
        with self.assertRaises(raccoon_socks5.Socks5Error):
            raccoon_socks5.parse_socks5_url("socks5://:1080")

        self.assertEqual(
            raccoon_settings.normalize_proxy_url("socks5://10.0.0.2:1080:alice:secret"),
            "socks5://alice:secret@10.0.0.2:1080",
        )

    def test_no_auth_and_domain_remote_resolution(self):
        socks = _MockSocks5Server("127.0.0.1", self.http_port, auth=None)
        self.addCleanup(socks.close)
        proxy = "socks5://127.0.0.1:%d" % socks.port

        opener = raccoon_socks5.build_opener(proxy)
        with opener.open("http://127.0.0.1:%d/ping" % self.http_port, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.read().decode("utf-8"), "ok:/ping")
        self.assertEqual(socks.seen_connects[0], (1, "127.0.0.1", self.http_port))

        # 域名必须按 ATYP=0x03 交给代理远端解析。
        with opener.open("http://socks5-remote.invalid:%d/exit" % self.http_port, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.read().decode("utf-8"), "ok:/exit")
        self.assertEqual(socks.seen_connects[1], (3, "socks5-remote.invalid", self.http_port))

    def test_authenticated_through_gateway_opener(self):
        socks = _MockSocks5Server("127.0.0.1", self.http_port, auth=("alice", "p@ss:1"))
        self.addCleanup(socks.close)
        proxy = "socks5h://alice:p%40ss%3A1@127.0.0.1:" + str(socks.port)
        target = "http://remote-check.invalid:%d/whoami" % self.http_port

        # 网关真实出站入口：raccoon_client._opener(proxy)。
        with rc._opener(proxy).open(target, timeout=5) as resp:
            self.assertEqual(resp.read().decode("utf-8"), "ok:/whoami")

    def test_auth_failure_and_connect_refused_raise_urlerror(self):
        bad_auth = _MockSocks5Server("127.0.0.1", self.http_port, auth=("alice", "secret"))
        self.addCleanup(bad_auth.close)
        opener = raccoon_socks5.build_opener("socks5://alice:wrong@127.0.0.1:%d" % bad_auth.port)
        with self.assertRaises(urllib.error.URLError) as ctx1:
            opener.open("http://127.0.0.1:%d/ping" % self.http_port, timeout=5)
        self.assertIsInstance(ctx1.exception.reason, raccoon_socks5.Socks5Error)

        refuse = _MockSocks5Server("127.0.0.1", self.http_port, auth=None, fail_rep=0x05)
        self.addCleanup(refuse.close)
        opener2 = raccoon_socks5.build_opener("socks5://127.0.0.1:%d" % refuse.port)
        with self.assertRaises(urllib.error.URLError) as ctx2:
            opener2.open("http://127.0.0.1:%d/ping" % self.http_port, timeout=5)
        self.assertIn("connection refused by destination", str(ctx2.exception.reason))


if __name__ == "__main__":
    unittest.main(verbosity=2)

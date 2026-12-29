# -*- coding: utf-8 -*-
"""R-13 上游连接复用/阶段打点离线测试（只连本机临时 HTTP/HTTPS 服务）。"""

import json
import os
import socket
import ssl
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for path in (ROOT, HERE):
    if path not in sys.path:
        sys.path.insert(0, path)

import raccoon_http as rh  # noqa: E402
import raccoon_client as rc  # noqa: E402
import _harness  # noqa: E402

TLS_DIR = os.path.join(HERE, "fixtures", "tls")
CERT_FILE = os.path.join(TLS_DIR, "cert.pem")
KEY_FILE = os.path.join(TLS_DIR, "key.pem")


def _client_tls_context():
    ctx = ssl.create_default_context(cafile=CERT_FILE)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    return ctx


class _CountingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, handler):
        self.accepts = 0
        super().__init__(server_address, handler)

    def get_request(self):
        sock, addr = super().get_request()
        self.accepts += 1
        return sock, addr


def _make_handler(state):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _reply(self, obj, close=False, reuse_after_close=False):
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if close:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            self.wfile.write(raw)
            self.wfile.flush()
            if reuse_after_close:
                # 响应头仍是 keep-alive，但服务端写完就断开，模拟空闲连接失效
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        def do_GET(self):
            state["served"] += 1
            if self.path.startswith("/err"):
                raw = b'{"code":500,"message":"boom"}'
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                self.wfile.flush()
                return
            if self.path.startswith("/close-after"):
                self._reply({"path": self.path, "served": state["served"]},
                            reuse_after_close=True)
                return
            if self.path.startswith("/close-now"):
                self._reply({"path": self.path}, close=True)
                return
            self._reply({
                "path": self.path,
                "host": self.headers.get("Host"),
                "served": state["served"],
            })

    return Handler


class _ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        # HTTP 代理：请求行是绝对 URL；只回显，不真的外连
        body = json.dumps({
            "via": "proxy",
            "path": self.path,
            "host": self.headers.get("Host"),
        }, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def do_CONNECT(self):
        host, port = self.path.rsplit(":", 1)
        upstream = socket.create_connection((host, int(port)), timeout=5)
        self.send_response(200, "Connection established")
        self.end_headers()
        self.wfile.flush()
        client = self.connection

        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        threading.Thread(target=pump, args=(client, upstream), daemon=True).start()
        pump(upstream, client)
        try:
            upstream.close()
        except OSError:
            pass
        self.close_connection = True


class _SingleUseHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        self.server.requests.append({
            "path": self.path,
            "connection": self.headers.get("Connection"),
        })
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/second")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        raw = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class SingleUseRequestTest(unittest.TestCase):
    """单次请求（旋转 refresh_token）：新建连接、不重试、不跟 3xx、不回池。"""

    def setUp(self):
        rh.upstream_pool_clear()
        rh.reset_upstream_timing()
        self.srv = _CountingHTTPServer(("127.0.0.1", 0), _SingleUseHandler)
        self.srv.requests = []
        threading.Thread(target=self.srv.serve_forever, daemon=True,
                         kwargs={"poll_interval": 0.01}).start()
        self.base = "http://127.0.0.1:%d" % self.srv.server_address[1]

    def tearDown(self):
        try:
            self.srv.shutdown()
            self.srv.server_close()
        except Exception:
            pass
        rh.upstream_pool_clear()
        rh.reset_upstream_timing()

    def test_single_use_fresh_connection_close_and_no_reuse(self):
        for _ in range(2):
            status, raw = rh._http("POST", self.base + "/refresh", body=b"{}",
                                   timeout=5, single_use=True)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw.decode()), {"ok": True})
        self.assertEqual(self.srv.accepts, 2)
        self.assertEqual([r["connection"] for r in self.srv.requests],
                         ["close", "close"])
        self.assertEqual(rh.upstream_timing_snapshot()["pool"]["idle"], 0)

    def test_single_use_does_not_follow_redirect(self):
        status, _raw = rh._http("POST", self.base + "/redirect", body=b"{}",
                                timeout=5, single_use=True)
        self.assertEqual(status, 302)
        self.assertEqual(len(self.srv.requests), 1)
        self.assertEqual(self.srv.requests[0]["path"], "/redirect")

    def test_connection_refused_is_upstream_not_sent(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        with self.assertRaises(rc.UpstreamNotSent):
            rh._http("POST", "http://127.0.0.1:%d/refresh" % port, body=b"{}",
                     timeout=2, single_use=True)


class UpstreamPoolTest(unittest.TestCase):
    def setUp(self):
        self._servers = []
        self._saved_ctx = rh._SSL_CONTEXT
        self._saved_direct = rh._DIRECT_OPENER
        rh.upstream_pool_clear()
        rh.reset_upstream_timing()

    def tearDown(self):
        rh.upstream_pool_clear()
        rh.reset_upstream_timing()
        rh._SSL_CONTEXT = self._saved_ctx
        rh._DIRECT_OPENER = self._saved_direct
        rc._DIRECT_OPENER = self._saved_direct
        for srv in reversed(self._servers):
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass

    def _start(self, tls=False, proxy=False):
        if proxy:
            srv = _CountingHTTPServer(("127.0.0.1", 0), _ProxyHandler)
        else:
            state = {"served": 0}
            srv = _CountingHTTPServer(("127.0.0.1", 0), _make_handler(state))
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(CERT_FILE, KEY_FILE)
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            # 测试用 CA=自签证书的校验上下文（仍要求主机名校验）；不改生产默认
            rh._SSL_CONTEXT = _client_tls_context()
            rh._DIRECT_OPENER = rh._build_timed_opener("")
            rc._DIRECT_OPENER = rh._DIRECT_OPENER
        threading.Thread(target=srv.serve_forever, daemon=True,
                         kwargs={"poll_interval": 0.01}).start()
        self._servers.append(srv)
        return srv, srv.server_address[1]

    def test_https_reuses_connection_with_cert_and_hostname_check(self):
        srv, port = self._start(tls=True)
        url = "https://localhost:%d/a" % port
        for _ in range(2):
            status, raw = rc._http("GET", url, timeout=5)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw.decode())["path"], "/a")
        self.assertEqual(srv.accepts, 1)
        snap = rc.upstream_timing_snapshot()
        self.assertEqual(snap["requests"], 2)
        self.assertEqual(snap["reused"], 1)
        self.assertEqual(snap["pool_hits"], 1)
        self.assertEqual(snap["pool_misses"], 1)
        self.assertEqual(snap["phases"]["dns"]["count"], 1)
        self.assertEqual(snap["phases"]["connect"]["count"], 1)
        self.assertEqual(snap["phases"]["tls"]["count"], 1)
        self.assertEqual(snap["phases"]["ttfb"]["count"], 2)
        self.assertEqual(snap["phases"]["body"]["count"], 2)
        self.assertGreater(snap["phases"]["ttfb"]["avg_ms"], 0.0)
        # 证书只签 localhost：用 IP 访问必须校验失败，不得退化为不校验证书
        with self.assertRaises(rc.RaccoonUnavailable):
            rc._http("GET", "https://127.0.0.1:%d/a" % port, timeout=5)
        self.assertGreaterEqual(rc.upstream_timing_snapshot()["errors"], 1)

    def test_http_reuses_and_handles_peer_close_and_connection_close(self):
        srv, port = self._start()
        base = "http://127.0.0.1:%d" % port
        for i in range(3):
            status, _raw = rc._http("GET", base + "/keep?i=%d" % i, timeout=5)
            self.assertEqual(status, 200)
        self.assertEqual(srv.accepts, 1)
        snap = rc.upstream_timing_snapshot()
        self.assertEqual(snap["reused"], 2)
        self.assertEqual(snap["pool_hits"], 2)
        # 服务端在 keep-alive 响应后主动断开：下个请求自动重建
        status, _raw = rc._http("GET", base + "/close-after", timeout=5)
        self.assertEqual(status, 200)
        time.sleep(0.05)
        status, _raw = rc._http("GET", base + "/after-close", timeout=5)
        self.assertEqual(status, 200)
        self.assertEqual(srv.accepts, 2)
        # 失效连接若未被空闲检查提前识别，请求失败后也自动换新连接重试一次
        status, _raw = rc._http("GET", base + "/close-after", timeout=5)
        self.assertEqual(status, 200)
        time.sleep(0.05)
        with mock.patch.object(rh, "_idle_conn_alive", lambda conn: True):
            status, _raw = rc._http("GET", base + "/retry-after-close", timeout=5)
        self.assertEqual(status, 200)
        self.assertEqual(srv.accepts, 3)
        # 4xx/5xx 响应读完同样可归还池
        status, raw = rc._http("GET", base + "/err", timeout=5)
        self.assertEqual(status, 500)
        self.assertIn(b"boom", raw)
        status, _raw = rc._http("GET", base + "/after-err", timeout=5)
        self.assertEqual(status, 200)
        self.assertEqual(srv.accepts, 3)
        # Connection: close 响应不归还池
        status, _raw = rc._http("GET", base + "/close-now", timeout=5)
        self.assertEqual(status, 200)
        status, _raw = rc._http("GET", base + "/after-close-now", timeout=5)
        self.assertEqual(status, 200)
        self.assertEqual(srv.accepts, 4)

    def test_idle_expiry_and_pool_disable_fallback(self):
        srv, port = self._start()
        base = "http://127.0.0.1:%d" % port
        with mock.patch.object(rh, "_pool_idle_seconds", lambda: 0.05):
            self.assertEqual(rc._http("GET", base + "/1", timeout=5)[0], 200)
            time.sleep(0.09)
            self.assertEqual(rc._http("GET", base + "/2", timeout=5)[0], 200)
        self.assertEqual(srv.accepts, 2)
        # 关闭开关：每次都新建连接（旧 urllib 路径），打点仍有 ttfb/body/dns
        srv2, port2 = self._start()
        rh.reset_upstream_timing()
        with mock.patch.dict(os.environ, {"RACCOON_UPSTREAM_POOL": "0"}):
            for i in range(2):
                self.assertEqual(
                    rc._http("GET", "http://127.0.0.1:%d/f%d" % (port2, i),
                             timeout=5)[0], 200)
            snap = rc.upstream_timing_snapshot()
            self.assertFalse(snap["pool"]["enabled"])
        self.assertEqual(srv2.accepts, 2)
        self.assertEqual(snap["reused"], 0)
        self.assertEqual(snap["pool_hits"], 0)
        self.assertEqual(snap["phases"]["dns"]["count"], 2)

    def test_pool_keys_include_host_and_proxy(self):
        srv, port = self._start()
        urls = ["http://localhost:%d/k" % port, "http://127.0.0.1:%d/k" % port,
                "http://localhost:%d/k2" % port]
        for url in urls:
            self.assertEqual(rc._http("GET", url, timeout=5)[0], 200)
        self.assertEqual(srv.accepts, 2)
        snap = rc.upstream_timing_snapshot()
        self.assertEqual(snap["reused"], 1)
        self.assertIn("localhost", snap["hosts"])
        self.assertIn("127.0.0.1", snap["hosts"])

        proxy_a, pa = self._start(proxy=True)
        proxy_b, pb = self._start(proxy=True)
        target = "http://origin.invalid/x"
        for proxy_url in ("http://127.0.0.1:%d" % pa,
                          "http://127.0.0.1:%d" % pb,
                          "http://127.0.0.1:%d" % pa):
            status, raw = rc._http("GET", target, timeout=5, proxy=proxy_url)
            self.assertEqual(status, 200)
            payload = json.loads(raw.decode())
            self.assertEqual(payload["host"], "origin.invalid")
            self.assertEqual(payload["path"], target)
        self.assertEqual(proxy_a.accepts, 1)
        self.assertEqual(proxy_b.accepts, 1)

        # HTTPS 经 HTTP CONNECT 代理：池化复用同一条 TLS 隧道
        tls_srv, tls_port = self._start(tls=True)
        proxy_c, pc = self._start(proxy=True)
        purl = "http://127.0.0.1:%d" % pc
        url = "https://localhost:%d/tunnel" % tls_port
        for _ in range(2):
            status, raw = rc._http("GET", url, timeout=5, proxy=purl)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw.decode())["path"], "/tunnel")
        self.assertEqual(proxy_c.accepts, 1)
        self.assertEqual(tls_srv.accepts, 1)

    def test_admin_state_exposes_timing_snapshot(self):
        _harness.new_data_dir("raccoon-pool-admin-")
        httpd, base = _harness.start_gateway()
        try:
            status, _hdrs, body = _harness.call_json(base, "GET", "/admin/state")
            self.assertEqual(status, 200)
            self.assertIn("upstream_http", body)
            timing = body["upstream_http"]
            for phase in ("dns", "connect", "tls", "ttfb", "body"):
                self.assertIn(phase, timing["phases"])
            self.assertIn("enabled", timing["pool"])
        finally:
            _harness.stop_gateway(httpd)


if __name__ == "__main__":
    unittest.main(verbosity=2)

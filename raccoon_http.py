# -*- coding: utf-8 -*-
"""HTTP transport 与上游错误精准分类。

从 ``raccoon_client.py`` 的原有 ``# ----`` 分节机械搬移而来；行为与拆分前逐字等价。
跨模块的纯工具/常量直接 import；测试会 monkeypatch 或存在循环依赖的名字经
``raccoon_client`` 晚绑定读取，保持拆分前「单模块全局命名空间」下 monkeypatch 的语义。
"""

import base64
import http.client
import json
import os
import re
import select
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import raccoon_socks5

from raccoon_errors import (
    CONTEXT_LIMIT_MESSAGE, RaccoonAuthError, RaccoonBadRequest, RaccoonBusy,
    RaccoonContextLimit, RaccoonNotFound, RaccoonRejected, RaccoonRestricted,
    RaccoonServerError, RaccoonUnavailable, RaccoonUpstreamError, UpstreamNotSent,
)
from raccoon_base import (
    ERROR_BODY_MAX, RISK_CONTROL_COOLDOWNS, USER_AGENT,
)


# ---------------------------------------------------------------------------
# HTTP 底层与错误精准分类
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# 上游耗时打点（DNS / TCP connect / TLS / TTFB / 正文）
# ---------------------------------------------------------------------------
# 只在进程内累计，无第三方依赖；通过 /admin/state 的 upstream_http 字段或
# raccoon_http.upstream_timing_snapshot() 读取。分阶段样本只在对应阶段确实
# 发生时才计数（连接复用时不虚增 dns/connect/tls 样本）。

_UPSTREAM_TIMING_PHASES = ("dns", "connect", "tls", "ttfb", "body")
_UPSTREAM_TIMING_LOCK = threading.Lock()
_MAX_TIMING_HOSTS = 32


def _new_phase_stat():
    return {"count": 0, "total_ms": 0.0, "max_ms": 0.0}


def _new_upstream_stats():
    return {
        "requests": 0,
        "reused": 0,
        "errors": 0,
        "http_errors": 0,
        "pool_hits": 0,
        "pool_misses": 0,
        "phases": {name: _new_phase_stat() for name in _UPSTREAM_TIMING_PHASES},
        "hosts": {},
    }


_UPSTREAM_STATS = _new_upstream_stats()


class _UpstreamTimingCtx(object):
    __slots__ = ("host", "events", "reused")

    def __init__(self, host):
        self.host = host
        self.events = []
        self.reused = False

    def add(self, phase, seconds):
        try:
            val = float(seconds)
        except (TypeError, ValueError):
            return
        if val >= 0.0:
            self.events.append((phase, val))


_UPSTREAM_TIMING_LOCAL = threading.local()


def _current_timing_ctx():
    return getattr(_UPSTREAM_TIMING_LOCAL, "ctx", None)


def _timing_record(phase, seconds):
    ctx = _current_timing_ctx()
    if ctx is not None:
        ctx.add(phase, seconds)


def _timing_host_bucket(stats, host):
    hosts = stats["hosts"]
    bucket = hosts.get(host)
    if bucket is None:
        if len(hosts) >= _MAX_TIMING_HOSTS:
            return None
        bucket = {"requests": 0, "reused": 0, "dns_ms": 0.0, "connect_ms": 0.0,
                  "tls_ms": 0.0, "ttfb_ms": 0.0, "body_ms": 0.0}
        hosts[host] = bucket
    return bucket


def _upstream_record_phase(phase, seconds, host=None):
    """记录一次阶段耗时（毫秒精度浮点）；host 为空时只累计全局。"""
    if phase not in _UPSTREAM_TIMING_PHASES:
        return
    try:
        ms = max(0.0, float(seconds) * 1000.0)
    except (TypeError, ValueError):
        return
    with _UPSTREAM_TIMING_LOCK:
        slot = _UPSTREAM_STATS["phases"][phase]
        slot["count"] += 1
        slot["total_ms"] += ms
        if ms > slot["max_ms"]:
            slot["max_ms"] = ms
        if host:
            bucket = _timing_host_bucket(_UPSTREAM_STATS, host)
            if bucket is not None:
                bucket[phase + "_ms"] = bucket.get(phase + "_ms", 0.0) + ms


def _upstream_finish_timing(ctx, ttfb=None, http_error=False, error=False):
    if ctx is None:
        return
    if ttfb is not None:
        ctx.add("ttfb", ttfb)
    with _UPSTREAM_TIMING_LOCK:
        stats = _UPSTREAM_STATS
        stats["requests"] += 1
        if ctx.reused:
            stats["reused"] += 1
        if http_error:
            stats["http_errors"] += 1
        if error:
            stats["errors"] += 1
        bucket = _timing_host_bucket(stats, ctx.host)
        if bucket is not None:
            bucket["requests"] += 1
            if ctx.reused:
                bucket["reused"] += 1
        for phase, seconds in ctx.events:
            if phase not in _UPSTREAM_TIMING_PHASES:
                continue
            ms = max(0.0, float(seconds) * 1000.0)
            slot = stats["phases"][phase]
            slot["count"] += 1
            slot["total_ms"] += ms
            if ms > slot["max_ms"]:
                slot["max_ms"] = ms
            if bucket is not None:
                bucket[phase + "_ms"] = bucket.get(phase + "_ms", 0.0) + ms


def reset_upstream_timing():
    """清空累计打点（不改动已缓存的连接池）。"""
    with _UPSTREAM_TIMING_LOCK:
        fresh = _new_upstream_stats()
        _UPSTREAM_STATS.clear()
        _UPSTREAM_STATS.update(fresh)


def upstream_timing_snapshot(reset=False):
    """返回打点快照：总请求/复用/错误 + 各阶段平均/最大耗时 + 按 host 汇总。"""
    with _UPSTREAM_TIMING_LOCK:
        stats = _UPSTREAM_STATS
        phases = {}
        for name in _UPSTREAM_TIMING_PHASES:
            slot = stats["phases"][name]
            count = slot["count"]
            total = slot["total_ms"]
            phases[name] = {
                "count": count,
                "total_ms": round(total, 3),
                "avg_ms": round(total / count, 3) if count else 0.0,
                "max_ms": round(slot["max_ms"], 3),
            }
        hosts = {}
        for host, bucket in stats["hosts"].items():
            hosts[host] = {k: (round(v, 3) if isinstance(v, float) else v)
                           for k, v in bucket.items()}
        out = {
            "requests": stats["requests"],
            "reused": stats["reused"],
            "errors": stats["errors"],
            "http_errors": stats["http_errors"],
            "pool_hits": stats["pool_hits"],
            "pool_misses": stats["pool_misses"],
            "phases": phases,
            "hosts": hosts,
        }
        if reset:
            fresh = _new_upstream_stats()
            stats.clear()
            stats.update(fresh)
    out["pool"] = _upstream_pool_stats()
    return out


# ---------------------------------------------------------------------------
# 上游 keep-alive 连接池（按 proxy + scheme + host + port 键控，小容量）
# ---------------------------------------------------------------------------
# 仅标准库 http.client；直接连接、SOCKS5 代理与 http:// 隧道代理走池，
# 其它代理形态回退到旧 urllib opener。SSE 流式响应读完即弃（不归还池，
# 因为 [DONE] 先于 EOF 且关闭时会 abort socket）；普通响应读尽且
# will_close=False 时才归还。每次借出前做空闲检查，失效/超时自动重建。

_POOL_LOCK = threading.Lock()
_POOL = {}
_POOL_MAX_KEYS = 32


def _pool_idle_seconds():
    raw = os.environ.get("RACCOON_UPSTREAM_POOL_IDLE_SECONDS", "60")
    try:
        return max(1.0, float(raw or 60.0))
    except (TypeError, ValueError):
        return 60.0


def _pool_max_idle_per_key():
    raw = os.environ.get("RACCOON_UPSTREAM_POOL_MAX_IDLE", "4")
    try:
        return max(1, int(raw or 4))
    except (TypeError, ValueError):
        return 4


def _close_quiet(conn):
    if conn is None:
        return
    try:
        conn.close()
    except Exception:  # noqa: BLE001
        pass


def _upstream_stat_bump(field, delta=1):
    with _UPSTREAM_TIMING_LOCK:
        _UPSTREAM_STATS[field] = _UPSTREAM_STATS.get(field, 0) + int(delta)


def _upstream_pool_stats():
    with _POOL_LOCK:
        keys = len(_POOL)
        idle = sum(len(v) for v in _POOL.values())
    return {
        "enabled": upstream_pool_enabled(),
        "keys": keys,
        "idle": idle,
        "max_keys": _POOL_MAX_KEYS,
        "max_idle_per_key": _pool_max_idle_per_key(),
        "idle_seconds": _pool_idle_seconds(),
    }


def upstream_pool_clear():
    """关闭并清空池内空闲连接（测试/退出时用）。"""
    with _POOL_LOCK:
        conns = [conn for entries in _POOL.values()
                 for conn, _ts in entries]
        _POOL.clear()
    for conn in conns:
        _close_quiet(conn)


def _idle_conn_alive(conn):
    sock = getattr(conn, "sock", None)
    if sock is None:
        return False
    try:
        if sock.fileno() < 0:
            return False
        readable, _, _ = select.select([sock], [], [], 0)
        return not readable
    except Exception:  # noqa: BLE001
        return False


def _pool_take(key):
    """借出一条空闲连接；过期/被对端关闭的直接丢弃并继续找。"""
    now = time.monotonic()
    idle_limit = _pool_idle_seconds()
    stale = []
    chosen = None
    with _POOL_LOCK:
        entries = _POOL.get(key)
        while entries:
            conn, ts = entries.pop()
            if now - ts > idle_limit or not _idle_conn_alive(conn):
                stale.append(conn)
                continue
            chosen = conn
            break
        if entries is not None and not entries:
            _POOL.pop(key, None)
    for conn in stale:
        _close_quiet(conn)
    return chosen


def _pool_put(key, conn):
    if conn is None:
        return
    if getattr(conn, "sock", None) is None:
        _close_quiet(conn)
        return
    now = time.monotonic()
    idle_limit = _pool_idle_seconds()
    max_idle = _pool_max_idle_per_key()
    to_close = []
    with _POOL_LOCK:
        # prune expired / dead idle entries first
        for k in list(_POOL.keys()):
            entries = _POOL[k]
            keep = []
            for c, ts in entries:
                if now - ts > idle_limit or not _idle_conn_alive(c):
                    to_close.append(c)
                else:
                    keep.append((c, ts))
            if keep:
                _POOL[k] = keep
            else:
                _POOL.pop(k, None)
        entries = _POOL.setdefault(key, [])
        entries.append((conn, now))
        if len(entries) > max_idle:
            old_conn, _ts = entries.pop(0)
            to_close.append(old_conn)
        if len(_POOL) > _POOL_MAX_KEYS and key in _POOL:
            victim = None
            victim_oldest = None
            for k, vals in _POOL.items():
                if k == key or not vals:
                    continue
                oldest = min(ts for _c, ts in vals)
                if victim_oldest is None or oldest < victim_oldest:
                    victim = k
                    victim_oldest = oldest
            if victim is not None:
                for c, _ts in _POOL.pop(victim, []):
                    to_close.append(c)
    for c in to_close:
        _close_quiet(c)


def _parse_http_proxy(proxy):
    """解析 http:// HTTP 代理（含可选 user:pass）；其它形态返回 None 回退 opener。"""
    raw = str(proxy or "").strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parsed = urllib.parse.urlsplit(raw)
        if parsed.scheme.lower() != "http" or not parsed.hostname:
            return None
        port = parsed.port or 80
        if not (1 <= port <= 65535):
            return None
    except Exception:  # noqa: BLE001
        return None
    auth = None
    user = urllib.parse.unquote(parsed.username or "")
    password = urllib.parse.unquote(parsed.password or "")
    if user and password:
        creds = ("%s:%s" % (user, password)).encode("utf-8")
        auth = "Basic " + base64.b64encode(creds).decode("ascii")
    return {"host": parsed.hostname, "port": port, "auth": auth}


class _TimedSocks5HTTPConnection(raccoon_socks5.Socks5HTTPConnection):
    def connect(self):
        started = time.perf_counter()
        self.sock = raccoon_socks5.create_socks5_socket(
            self._proxy_info, self.host, self.port,
            timeout=self.timeout, source_address=self.source_address)
        _timing_record("connect", time.perf_counter() - started)
        if self._tunnel_host:
            self._tunnel()


class _TimedSocks5HTTPSConnection(raccoon_socks5.Socks5HTTPSConnection):
    def connect(self):
        started = time.perf_counter()
        raw_sock = raccoon_socks5.create_socks5_socket(
            self._proxy_info, self.host, self.port,
            timeout=self.timeout, source_address=self.source_address)
        _timing_record("connect", time.perf_counter() - started)
        tls_started = time.perf_counter()
        try:
            self.sock = self._context.wrap_socket(
                raw_sock, server_hostname=self.host)
        except Exception:
            try:
                raw_sock.close()
            except Exception:  # noqa: BLE001
                pass
            raise
        _timing_record("tls", time.perf_counter() - tls_started)


def _make_pooled_connection(scheme, host, port, timeout, proxy):
    """按目标与代理类型构造连接；不支持的代理形态返回 None（回退 opener）。"""
    if not proxy:
        if scheme == "https":
            return _TimedHTTPSConnection(host, port, timeout=timeout,
                                         context=_SSL_CONTEXT)
        return _TimedHTTPConnection(host, port, timeout=timeout)
    info = raccoon_socks5.parse_socks5_url(proxy)
    if info is not None:
        if scheme == "https":
            return _TimedSocks5HTTPSConnection(
                host, port, timeout=timeout, context=_SSL_CONTEXT,
                proxy_info=info)
        return _TimedSocks5HTTPConnection(host, port, timeout=timeout,
                                          proxy_info=info)
    http_proxy = _parse_http_proxy(proxy)
    if http_proxy is None:
        return None
    if scheme == "https":
        conn = _TimedHTTPSConnection(http_proxy["host"], http_proxy["port"],
                                     timeout=timeout, context=_SSL_CONTEXT)
        tunnel_headers = None
        if http_proxy["auth"]:
            tunnel_headers = {"Proxy-Authorization": http_proxy["auth"]}
        conn.set_tunnel(host, port, headers=tunnel_headers)
        return conn
    conn = _TimedHTTPConnection(http_proxy["host"], http_proxy["port"],
                                timeout=timeout)
    conn._rc_http_proxy = True
    conn._rc_proxy_auth = http_proxy["auth"]
    return conn


def _host_header_for(parsed, scheme, port):
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = "[" + host + "]"
    if parsed.port and not ((scheme == "http" and port == 80)
                            or (scheme == "https" and port == 443)):
        host += ":%d" % parsed.port
    return host


def _pooled_request_parts(conn, scheme, parsed, port, headers):
    host_header = _host_header_for(parsed, scheme, port)
    hdrs = dict(headers or {})
    hdrs.setdefault("Host", host_header)
    selector = urllib.parse.urlunsplit(
        ("", "", parsed.path or "/", parsed.query, ""))
    if getattr(conn, "_rc_http_proxy", False):
        selector = urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path or "/",
             parsed.query, ""))
        auth = getattr(conn, "_rc_proxy_auth", None)
        if auth:
            hdrs["Proxy-Authorization"] = auth
    return selector, hdrs


class _PooledResponse(object):
    """把 http.client.HTTPResponse 包装成可归还连接池的响应。"""

    def __init__(self, resp, conn, key, reusable):
        self._resp = resp
        self._conn = conn
        self._key = key
        self._reusable = bool(reusable)
        self._released = False
        self._lock = threading.Lock()
        self.status = resp.status
        self.headers = resp.headers
        self.msg = resp.reason
        self.reason = resp.reason
        self.url = ""

    @property
    def fp(self):
        return self._resp.fp

    def __getattr__(self, name):
        return getattr(self._resp, name)

    def _release(self, keep):
        with self._lock:
            if self._released:
                return
            self._released = True
            conn = self._conn
            self._conn = None
        if keep:
            _pool_put(self._key, conn)
        else:
            _close_quiet(conn)

    def _after_read(self):
        if self._released:
            return
        try:
            closed = self._resp.isclosed()
        except Exception:  # noqa: BLE001
            closed = False
        will_close = bool(getattr(self._resp, "will_close", True))
        if self._reusable and closed and not will_close:
            self._release(True)
        elif closed or will_close:
            # 非流式响应已读完但服务端要求关闭，或流式读到 EOF：丢弃连接
            if not self._reusable:
                return
            self._release(False)

    def read(self, amt=None):
        data = self._resp.read(amt)
        if amt is None or data == b"" or self._resp.isclosed():
            self._after_read()
        return data

    def readline(self, *args):
        line = self._resp.readline(*args)
        if line == b"":
            self._after_read()
        return line

    def close(self):
        if self._released:
            return
        try:
            self._resp.close()
        except Exception:  # noqa: BLE001
            pass
        self._release(False)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


def _open_upstream_pooled(method, url, headers, body, timeout, proxy, ctx,
                          single_use=False):
    """尝试池化打开；不支持/Redirect 返回 None 回退 urllib opener。

    ``single_use=True``（旋转 refresh_token 这类只能发送一次的请求）：
    强制新建连接、先显式 ``connect()``（失败 = 请求未发出，抛 UpstreamNotSent），
    发送后不做任何重试、不跟随重定向、连接用完即弃（Connection: close）。
    """
    try:
        parsed = urllib.parse.urlsplit(str(url or ""))
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https") or not parsed.hostname:
            return None
        port = parsed.port or (443 if scheme == "https" else 80)
    except Exception:  # noqa: BLE001
        return None
    proxy = str(proxy or "").strip()
    # 先确认代理形态支持（不支持直接回退，不计 pool miss）
    if proxy:
        if raccoon_socks5.parse_socks5_url(proxy) is None                 and _parse_http_proxy(proxy) is None:
            return None
    key = (proxy, scheme, parsed.hostname, port)
    if single_use:
        conn = _make_pooled_connection(scheme, parsed.hostname, port,
                                       timeout, proxy)
        if conn is None:
            return None
        try:
            conn.connect()
        except Exception as exc:
            _close_quiet(conn)
            raise UpstreamNotSent("续期连接未建立：%s" % exc) from exc
        try:
            if conn.sock is not None:
                conn.sock.settimeout(timeout)
            selector, req_headers = _pooled_request_parts(
                conn, scheme, parsed, port, headers)
            req_headers["Connection"] = "close"
            conn.request(method, selector, body=body, headers=req_headers)
            raw_resp = conn.getresponse()
        except BaseException:
            _close_quiet(conn)
            raise
        wrapper = _PooledResponse(raw_resp, conn, key, reusable=False)
        if raw_resp.status >= 300:
            return urllib.error.HTTPError(
                url, raw_resp.status, raw_resp.reason, raw_resp.headers, wrapper)
        return wrapper
    for attempt in range(2):
        conn = _pool_take(key)
        reused = conn is not None
        if reused:
            ctx.reused = True
            _upstream_stat_bump("pool_hits")
        else:
            if attempt == 0:
                _upstream_stat_bump("pool_misses")
            ctx.reused = False
            conn = _make_pooled_connection(scheme, parsed.hostname, port,
                                           timeout, proxy)
            if conn is None:
                return None
        try:
            conn.timeout = timeout
            if conn.sock is not None:
                conn.sock.settimeout(timeout)
            selector, req_headers = _pooled_request_parts(
                conn, scheme, parsed, port, headers)
            conn.request(method, selector, body=body, headers=req_headers)
            raw_resp = conn.getresponse()
        except (socket.timeout, TimeoutError):
            _close_quiet(conn)
            if reused and attempt == 0:
                continue
            raise
        except (http.client.HTTPException, OSError) as exc:
            _close_quiet(conn)
            if reused and attempt == 0:
                continue
            if isinstance(exc, http.client.HTTPException)                     and not isinstance(exc, ConnectionError):
                raise urllib.error.URLError(exc)
            raise
        ct = str(raw_resp.headers.get("Content-Type") or "").lower()
        reusable = ("event-stream" not in ct) and not raw_resp.will_close
        wrapper = _PooledResponse(raw_resp, conn, key, reusable=reusable)
        if raw_resp.status >= 400:
            return urllib.error.HTTPError(
                url, raw_resp.status, raw_resp.reason, raw_resp.headers, wrapper)
        if 300 <= raw_resp.status < 400:
            wrapper.close()
            return None
        return wrapper
    return None


def _url_host_for_timing(url):
    try:
        return urllib.parse.urlsplit(str(url or "")).hostname or ""
    except Exception:  # noqa: BLE001
        return ""


def _timing_ctx_for_url(url):
    return _UpstreamTimingCtx(_url_host_for_timing(url))


def _upstream_record_body(url, seconds):
    host = _url_host_for_timing(url)
    if host:
        _upstream_record_phase("body", seconds, host=host)


# ---------------------------------------------------------------------------
# 带耗时的 http.client 连接（urllib opener 与连接池共用）
# ---------------------------------------------------------------------------

_SSL_CONTEXT = ssl.create_default_context()


def _timed_tcp_connect(conn):
    """解析 DNS、建立 TCP，并分别记录 dns/connect 阶段耗时。"""
    host, port = conn.host, conn.port
    started = time.perf_counter()
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    _timing_record("dns", time.perf_counter() - started)
    last_error = None
    for af, socktype, proto, _canonname, sockaddr in infos:
        sock = None
        try:
            sock = socket.socket(af, socktype, proto)
            if conn.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(conn.timeout)
            if conn.source_address:
                sock.bind(conn.source_address)
            t0 = time.perf_counter()
            sock.connect(sockaddr)
            _timing_record("connect", time.perf_counter() - t0)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return sock
        except OSError as exc:
            last_error = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    if last_error is not None:
        raise last_error
    raise OSError("getaddrinfo returned an empty list")


class _TimedHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = _timed_tcp_connect(self)
        if self._tunnel_host:
            self._tunnel()


class _TimedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        self.sock = _timed_tcp_connect(self)
        if self._tunnel_host:
            self._tunnel()
        server_hostname = self._tunnel_host or self.host
        started = time.perf_counter()
        try:
            self.sock = self._context.wrap_socket(
                self.sock, server_hostname=server_hostname)
        except Exception:
            try:
                if self.sock is not None:
                    self.sock.close()
            except Exception:  # noqa: BLE001
                pass
            raise
        _timing_record("tls", time.perf_counter() - started)


class _TimedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_TimedHTTPConnection, req)


class _TimedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_TimedHTTPSConnection, req,
                            context=self._context or _SSL_CONTEXT,
                            check_hostname=self._check_hostname)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """3xx 不跟随：不发第二次请求（刷新令牌请求单次使用）。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_timed_opener(proxy="", no_redirect=False):
    proxy = str(proxy or "").strip()
    extra = [_NoRedirectHandler()] if no_redirect else []
    if not proxy:
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _TimedHTTPHandler(),
            _TimedHTTPSHandler(context=_SSL_CONTEXT),
            *extra
        )
    info = raccoon_socks5.parse_socks5_url(proxy)
    if info is not None:
        return raccoon_socks5.build_opener(proxy, extra_handlers=extra,
                                           context=_SSL_CONTEXT)
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
        _TimedHTTPHandler(),
        _TimedHTTPSHandler(context=_SSL_CONTEXT),
        *extra
    )


_OPENER_CACHE = {}
_OPENER_LOCK = threading.Lock()
_DIRECT_OPENER = _build_timed_opener("")


def _opener(proxy=""):
    proxy = str(proxy or "").strip()
    if not proxy:
        return _DIRECT_OPENER
    with _OPENER_LOCK:
        opener = _OPENER_CACHE.get(proxy)
        if opener is None:
            # 代理槽统一走 raccoon_socks5：http(s) 保持 ProxyHandler，socks5(h)
            # 走纯标准库隧道（RFC 1928/1929），不再被 urllib 当成 HTTP 代理。
            opener = _build_timed_opener(proxy)
            _OPENER_CACHE[proxy] = opener
        return opener


def _quota_signal(lower):
    # 14018 / 1000007 是实测的余额不足业务码；1000007 来自 rsfree 12-15 线上
    # （HTTP 400 + code 1000007「积分余额不足」）。只认业务码，消息被转译/省略时也不漏判。
    if ("14018" in lower or "1000007" in lower
            or "credits exhausted" in lower or "point_exhausted" in lower):
        return True
    if "insufficient" in lower:
        for word in ("point", "credit", "balance", "quota", "余额", "积分", "额度"):
            if word in lower:
                return True
    for a, b in (("积分", "不足"), ("积分", "耗尽"), ("额度", "不足"), ("额度", "耗尽"),
                 ("余额", "不足"), ("余额", "耗尽"), ("quota", "exceeded"), ("quota", "exhausted")):
        if a in lower and b in lower:
            return True
    return False


def _limiter_signal(lower):
    # 200113 = 短时限流（「短时间内使用量较高 [200113]」，nircikt 0.4.22 实测）：
    # 走普通 429 退避，不能归账号级风控（200109）也不能当请求参数错（400）。
    return ("limiter_request_error" in lower
            or "request exceed max time" in lower
            or "200103" in lower
            or "200113" in lower)


_SERVICE_ERROR_RE = re.compile(r"(?<!\d)20090[1-5](?!\d)")


def _service_error_signal(text):
    """上游业务码 200901–200905 是服务错误，不能判成登录过期或账号风控。

    官方客户端 1.3.3 的 accountState 判定（Johorion / 5115qwq 转述，2026-12-18）：
    未授权 = 200001 / 200003 / 200009；服务错误 = 200901…200905；账号限制 = 200109。
    """
    return bool(_SERVICE_ERROR_RE.search(str(text or "")))


def _risk_control_code(text):
    """提取账号级风控业务码；措辞命中按 200109（niyou #171 的官方文案）。"""
    raw = str(text or "")
    if "200108" in raw:
        return "200108"
    if "200109" in raw:
        return "200109"
    for phrase in ("存在异常调用", "检测到异常调用", "非官方客户端"):
        if phrase in raw:
            return "200109"
    return ""


def _model_service_denied_signal(text):
    """200114「当前请求无权访问模型服务」：账号级模型服务被拒（不是登录过期）。

    2026-12-23 起出现（magpie-community 0.1.44/0.1.45 #2917、Johorion 0.2.30、
    wdvipa）：模型列表与全部对话都可能 403/200114，官方桌面端同样被拒。
    """
    raw = str(text or "")
    return "200114" in raw or "无权访问模型服务" in raw


def _restricted_signal(lower):
    """账号级风控（200108/200109）：必须先于通用 429 判定，否则会被当普通限流反复重试。"""
    for sig in ("200108", "200109", "非官方客户端", "临时限制使用",
                "account restricted", "device restricted", "risk control"):
        if sig in lower:
            return True
    return False


def _session_dead_signal(lower):
    # 200001 / 200003 / 200009 同属未授权（官方 1.3.3 accountState；
    # Johorion 0.2.26、soapwong 0.1.5、5115qwq 0.1.5、nircikt 0.4.22 实测）。
    for sig in ("unauthorized", "invalid token", "token expired", "token is expired",
                "token_expired", "authorization_verify_error", "invalid_grant",
                "200001", "200003", "200009", "登录态已失效", "凭证已失效", "请重新登录",
                "offline user session not found", "session expired",
                "session is not active", "session inactive", "invalid session",
                "session not found", "refresh token expired", "refresh token is expired",
                "refresh token invalid", "invalid refresh token",
                "refresh token not found", "token is not active", "token not active",
                "refresh_token_expired"):
        if sig in lower:
            return True
    return False


def _rejection_signal(lower):
    """内容 / 策略拒答的措辞：只认明确的审核说法，避免误伤未知 403。"""
    for sig in ("content blocked", "content moderation", "moderation",
                "sensitive content", "unsafe content", "prohibited content",
                "policy violation", "violates policy", "safety policy",
                "not allowed to generate",
                "内容审核", "审核未通过", "内容违规", "违规内容", "敏感内容",
                "涉及敏感", "81011"):
        if sig in lower:
            return True
    return False


def _content_filter_signal(lower):
    """上游明确的内容审核业务码：与状态码无关（rsfree 4043e17b / b3e5ac22）。

    只认业务码/字段名，不认泛化措辞：400 + 「content blocked」这类没有审核码的
    正文仍按 client 处理，保持既有判定不变。1026 必须与审核措辞同现才算数。
    """
    for sig in ("common_sensitive_words", "sensitive_words_error",
                "content has sensitive words", "new_sensitive", "100041"):
        if sig in lower:
            return True
    if "1026" in lower:
        for word in ("sensitive", "audit", "审核", "敏感", "内容"):
            if word in lower:
                return True
    return False


def _context_limit_signal(lower):
    """输入超过模型上下文上限（rsfree b2bd67bb 记录的多套上游文案）。"""
    for sig in ("exceeds the context limit", "range of input length",
                "windowexceedederror", "maximum context length",
                "context length exceeded", "context length exceeds",
                "reduce the length of the messages",
                "exceeds the context window", "context window exceeded",
                "prompt is too long", "input is too long",
                "超出上下文", "上下文长度超", "上下文超限", "上下文窗口超", "输入过长"):
        if sig in lower:
            return True
    return False


def _param_error_signal(lower):
    for sig in ("unexpected keyword argument", "unexpected keyword",
                "invalid parameter", "unsupported parameter",
                "extra fields not permitted", "invalid request body"):
        if sig in lower:
            return True
    return False


def _queue_unavailable(raw):
    flat = str(raw or "").replace("\\", "")
    return bool(re.search(r'"serviceAvailable"\s*:\s*false', flat, re.I))


def _classify_error(status, body_text):
    lower = str(body_text or "").lower()
    if status >= 400 and _param_error_signal(lower):
        return "client"
    if _service_error_signal(lower):
        # 200901–200905 是上游自身服务错误：即使外层是 401/403 也不能踢账号下线
        return "server"
    if _model_service_denied_signal(body_text):
        # 200114 当前请求无权访问模型服务：账号级模型服务被拒，不是登录过期
        return "model_denied"
    if (_restricted_signal(lower)
            or (status in (403, 429) and _risk_control_code(body_text))):
        return "restricted"
    if status >= 400 and _content_filter_signal(lower):
        # 明确审核码：账号无辜，不回显被拒正文（与 403 拒答同一出口）
        return "rejected"
    if status >= 400 and _context_limit_signal(lower):
        # 输入超上下文：请求本身的问题，不换号、不冷却
        return "context_limit"
    if status == 403 and _rejection_signal(lower) and not _session_dead_signal(lower):
        # 内容/策略拒答：账号无辜，不能按 session_dead 走「强刷 token + 重放 + 冷却」
        return "rejected"
    if _session_dead_signal(lower):
        # 业务码 200001/200003/200009 可能挂在 400/200 信封里，不只 401/403
        return "session_dead"
    if status in (403, 429) and _limiter_signal(lower):
        # 403/429 + 短时排队限流信号（200113/200103/limiter_request_error /
        # request exceed max time）：走普通限流退避，不能按登录失效惩罚账号
        return "soft_rate"
    if status == 403 and not lower.strip():
        # 空 body 403：火山 WAF 拦机房出口 IP（X-TT-System-Error: 3，Content-Length: 0；
        # Agent2Providers#84 / codearts2api-panel#27 / plugins#2969），与登录态无关。
        # 不能走 session_dead 强刷 token / 记认证失败。
        return "edge_denied"
    if status in (401, 403):
        return "session_dead"
    if status == 429:
        return "plan_limit" if _quota_signal(lower) else "soft_rate"
    if _quota_signal(lower) or status == 402:
        # 余额不足业务码（1000007/14018）即便被 5xx 信封裹挟也是额度问题：
        # 必须先于 502/504/5xx 判定，否则会被当网关错误重试罚号（08a）。
        return "plan_limit"
    if _limiter_signal(lower):
        return "soft_rate"
    if status in (502, 504):
        return "gateway"
    if status in (408, 499):
        return "client"
    if status >= 500:
        return "server"
    if status == 404:
        return "not_found"
    if _queue_unavailable(body_text):
        return "busy"
    if status >= 400:
        return "client"
    return "none"


def _classify_stream_text(raw):
    lower = str(raw or "").lower()
    if _queue_unavailable(raw):
        return "busy"
    if _service_error_signal(raw):
        return "server"
    if _model_service_denied_signal(raw):
        return "model_denied"
    if _restricted_signal(lower) or _risk_control_code(raw):
        return "restricted"
    if _content_filter_signal(lower) and not _session_dead_signal(lower):
        return "rejected"
    if _context_limit_signal(lower):
        return "context_limit"
    if _rejection_signal(lower) and not _session_dead_signal(lower):
        return "rejected"
    if _quota_signal(lower):
        return "plan_limit"
    if (_limiter_signal(lower) or "rate limit" in lower
            or "too many" in lower or "429" in str(raw)):
        return "soft_rate"
    if _session_dead_signal(lower) or "401" in str(raw):
        return "session_dead"
    if "server" in lower or "500" in str(raw) or "502" in str(raw):
        return "server"
    return "none"


def _error_text(raw):
    text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    try:
        parsed = json.loads(text)
    except Exception:
        return text.strip()[:500]
    if isinstance(parsed, dict):
        for key in ("message", "msg", "detail", "error_description"):
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()[:500]
        err = parsed.get("error")
        if isinstance(err, dict):
            for key in ("message", "detail", "type"):
                val = err.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()[:500]
        elif isinstance(err, str) and err.strip():
            return err.strip()[:500]
        code = parsed.get("code")
        if code not in (None, "", 0, "0"):
            return "code=%s" % code
    return text.strip()[:500]


def _error_code(raw):
    """从 JSON 错误体（顶层或 error/data 内）取业务码；取不到返回空串。"""
    if isinstance(raw, dict):
        parsed = raw
    else:
        text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
        try:
            parsed = json.loads(text)
        except Exception:
            return ""
    if not isinstance(parsed, dict):
        return ""
    for container in (parsed,
                      parsed.get("error") if isinstance(parsed.get("error"), dict) else None,
                      parsed.get("data") if isinstance(parsed.get("data"), dict) else None):
        if not isinstance(container, dict):
            continue
        code = container.get("code")
        if code in (None, "", 0, "0"):
            code = container.get("error_code")
        if code not in (None, "", 0, "0"):
            return str(code)
    return ""


def _raise_classified(kind, status, message, code=None):
    if kind == "context_limit":
        # 固定文案：不回显上游阈值/请求 id；走 BadRequest 分支（release + raise）
        raise RaccoonContextLimit(CONTEXT_LIMIT_MESSAGE, status=400,
                                  code="context_length_exceeded")
    if kind == "rejected":
        # 固定诊断文案：不把上游正文（可能含被拒内容）写进异常与用量流水
        raise RaccoonRejected("上游内容审核拒答（账号未受影响，未重试）",
                              status=status or 403, code=code)
    if kind == "session_dead":
        raise RaccoonAuthError(message, status=status or 401, code=code)
    if kind == "model_denied":
        # 200114：账号级模型服务被拒。不按登录过期强刷 token / 重放；
        # 由 open_chat 按 model_denied_cooldown_seconds 写 cool_until 软冷却（默认 30m），
        # 不再落 4h restricted_until 把同号 v1 非流式/控制面一起停掉。
        raise RaccoonRestricted(message or "当前请求无权访问模型服务 [200114]",
                                     status=status or 403, code="200114")
    if kind == "edge_denied":
        # 空 body 403（WAF 拦出口 IP）：短软冷却，不按登录失效处理。
        raise RaccoonBusy(message or "上游边缘节点临时拦截（空响应 403），请稍后重试",
                          status=429, code=code or "UPSTREAM_EDGE_DENIED")
    if kind == "restricted":
        risk_code = str(code or "")
        if risk_code not in RISK_CONTROL_COOLDOWNS:
            risk_code = _risk_control_code(message) or ""
        raise RaccoonRestricted(message, status=status or 400,
                                code=risk_code or "RESTRICTED")
    if kind == "client":
        raise RaccoonBadRequest(message, status=status or 400, code=code)
    if kind == "not_found":
        raise RaccoonNotFound(message, status=status or 404, code=code)
    if kind == "plan_limit":
        raise RaccoonUpstreamError(message, status=status or 429, code="CREDIT_EXHAUSTED")
    if kind == "soft_rate":
        raise RaccoonUpstreamError(message, status=429, code=code or "RATE_LIMIT")
    if kind == "busy":
        raise RaccoonBusy(message, status=429, code=code or "BUSY")
    if kind == "gateway":
        raise RaccoonServerError(message, status=status or 502, retryable=False, code=code)
    if kind == "server":
        raise RaccoonServerError(message, status=status or 502, retryable=True, code=code)
    raise RaccoonUpstreamError(message, status=status or 502, code=code)


def upstream_pool_enabled():
    """RACCOON_UPSTREAM_POOL=0/false/no/off 可强制回退旧的每请求新建连接路径。"""
    raw = os.environ.get("RACCOON_UPSTREAM_POOL")
    if raw is None:
        return True
    return str(raw).strip().lower() not in ("0", "false", "no", "off", "")


def _open_upstream(method, url, headers=None, body=None, timeout=30.0, proxy="",
                   single_use=False):
    """发一个上游请求并返回响应；统一记录 dns/connect/tls/ttfb 打点。

    连接池在池化路径可用时优先；禁用或代理类型不支持时回退到 urllib opener。
    ``single_use=True``：不走连接池复用/重试、不跟随重定向、Connection: close。
    """
    proxy = str(proxy or "").strip()
    req_headers = dict(headers or {})
    req_headers.setdefault("User-Agent", USER_AGENT)
    if single_use:
        req_headers["Connection"] = "close"
    ctx = _timing_ctx_for_url(url)
    prev = getattr(_UPSTREAM_TIMING_LOCAL, "ctx", None)
    _UPSTREAM_TIMING_LOCAL.ctx = ctx
    started = time.perf_counter()
    try:
        if upstream_pool_enabled():
            try:
                opened = _open_upstream_pooled(
                    method, url, req_headers, body, timeout, proxy, ctx,
                    single_use=single_use)
            except Exception:
                _upstream_finish_timing(ctx, error=True)
                raise
            if opened is not None:
                ttfb = time.perf_counter() - started
                _upstream_finish_timing(ctx, ttfb=ttfb, http_error=isinstance(opened, urllib.error.HTTPError))
                if isinstance(opened, urllib.error.HTTPError):
                    raise opened
                return opened
        req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
        try:
            opener = (_build_timed_opener(proxy, no_redirect=True)
                      if single_use else _opener(proxy))
            resp = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError:
            _upstream_finish_timing(ctx, ttfb=time.perf_counter() - started, http_error=True)
            raise
        except Exception:
            _upstream_finish_timing(ctx, error=True)
            raise
        _upstream_finish_timing(ctx, ttfb=time.perf_counter() - started)
        return resp
    finally:
        _UPSTREAM_TIMING_LOCAL.ctx = prev


def _http(method, url, headers=None, body=None, timeout=30.0, proxy="",
          single_use=False):
    req_headers = dict(headers or {})
    req_headers.setdefault("User-Agent", USER_AGENT)
    try:
        resp = _open_upstream(method, url, headers=req_headers, body=body,
                              timeout=timeout, proxy=proxy,
                              single_use=single_use)
        try:
            with resp as r:
                status = r.status
                started = time.perf_counter()
                raw = r.read(ERROR_BODY_MAX * 8)
                _upstream_record_body(url, time.perf_counter() - started)
                return status, raw
        except BaseException:
            try:
                resp.close()
            except Exception:  # noqa: BLE001
                pass
            raise
    except urllib.error.HTTPError as exc:
        try:
            started = time.perf_counter()
            raw = exc.read(ERROR_BODY_MAX)
            _upstream_record_body(url, time.perf_counter() - started)
        except Exception:
            raw = b""
        finally:
            try:
                exc.close()
            except Exception:  # noqa: BLE001
                pass
        return exc.code, raw
    except (urllib.error.URLError, socket.timeout, TimeoutError,
            ConnectionError, OSError, http.client.HTTPException) as exc:
        reason = getattr(exc, "reason", None) or exc
        raise RaccoonUnavailable("连不上小浣熊：%s - 请检查本机网络或代理。" % reason)


def _json_http(method, url, headers=None, body_obj=None, timeout=30.0, proxy="", unwrap=True):
    import raccoon_client as _rc
    raw_body = (json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
                if body_obj is not None else None)
    req_headers = dict(headers or {})
    if body_obj is not None:
        req_headers.setdefault("Content-Type", "application/json")
    req_headers.setdefault("Accept", "application/json")
    status, raw = _rc._http(method, url, req_headers, raw_body, timeout=timeout, proxy=proxy)
    text = raw.decode("utf-8", "replace")
    try:
        parsed = json.loads(text) if text.strip() else {}
    except Exception:
        parsed = None
    if status >= 400:
        msg = _error_text(raw)
        kind = _classify_error(status, text)
        code = _error_code(raw) or None
        _raise_classified(kind, status, msg or ("HTTP %d" % status), code=code)
    if not isinstance(parsed, dict):
        raise RaccoonServerError("小浣熊返回了无法解析的响应：%s" % text[:200], status=502)
    if not unwrap:
        return parsed
    biz_code = parsed.get("code")
    if biz_code not in (None, "", 0, "0"):
        msg = str(parsed.get("message") or parsed.get("msg")
                  or ("小浣熊拒绝请求 (code=%s)" % biz_code))
        kind = _classify_stream_text(text)
        if kind == "none":
            kind = "client"
        status = {
            "client": 400, "rejected": 403, "model_denied": 403, "session_dead": 401,
            "plan_limit": 429, "soft_rate": 429, "busy": 429,
            "restricted": 400, "not_found": 404,
        }.get(kind, 502)
        _raise_classified(kind, status, msg, code=str(biz_code))
    data = parsed.get("data")
    return data if isinstance(data, dict) else parsed

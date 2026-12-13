# -*- coding: utf-8 -*-
"""纯 Python 标准库 SOCKS5 代理隧道支持（RFC 1928 / RFC 1929）。

吸收自 niyouqianma/workbuddy2api-hub 的 wb_socks5.py（v2.6.1 · 574c901，#99）。
代理槽可填 `socks5://` / `socks5h://`：支持无密码与账号密码认证、IPv4/IPv6
与域名远程解析，保持本仓零第三方依赖。
"""

import http.client
import ipaddress
import socket
import struct
import urllib.parse
import urllib.request

DEFAULT_SOCKS5_PORT = 1080
_SCHEMES = ("socks5", "socks5h")

_REP_ERRORS = {
    0x01: "general SOCKS server failure",
    0x02: "connection not allowed by ruleset",
    0x03: "network unreachable",
    0x04: "host unreachable",
    0x05: "connection refused by destination",
    0x06: "TTL expired",
    0x07: "command not supported",
    0x08: "address type not supported",
}


class Socks5Error(OSError):
    """SOCKS5 handshake, authentication, or CONNECT failure."""


def parse_socks5_url(proxy_url):
    """解析 SOCKS5 代理 URL -> dict(scheme, host, port, user, password)，否则返回 None。"""
    raw = str(proxy_url or "").strip()
    if "://" not in raw:
        return None
    scheme, _, rest = raw.partition("://")
    scheme = scheme.strip().lower()
    if scheme not in _SCHEMES:
        return None
    authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    user = ""
    password = ""
    if "@" in authority:
        userinfo, _, authority = authority.rpartition("@")
        raw_user, sep, raw_pass = userinfo.partition(":")
        user = urllib.parse.unquote(raw_user)
        password = urllib.parse.unquote(raw_pass) if sep else ""
    hostport = urllib.parse.unquote(authority)
    if hostport.startswith("["):
        host, sep, tail = hostport[1:].partition("]")
        if not sep:
            raise Socks5Error("invalid SOCKS5 IPv6 proxy host: %r" % raw)
        port_text = tail.lstrip(":") if tail.startswith(":") else ""
        if tail and not tail.startswith(":"):
            raise Socks5Error("invalid SOCKS5 proxy authority: %r" % raw)
    elif ":" in hostport:
        host, _, port_text = hostport.rpartition(":")
    else:
        host, port_text = hostport, ""
    host = host.strip()
    if not host:
        raise Socks5Error("missing SOCKS5 proxy host")
    if port_text:
        if not port_text.isdigit():
            raise Socks5Error("invalid SOCKS5 proxy port: %r" % port_text)
        port = int(port_text)
        if not (1 <= port <= 65535):
            raise Socks5Error("SOCKS5 proxy port out of range: %d" % port)
    else:
        port = DEFAULT_SOCKS5_PORT
    return {
        "scheme": scheme,
        "host": host,
        "port": port,
        "user": user,
        "password": password,
    }


def is_socks5_proxy(proxy_url):
    """Return True when proxy_url uses socks5:// or socks5h://."""
    raw = str(proxy_url or "").strip()
    if "://" not in raw:
        return False
    return raw.partition("://")[0].strip().lower() in _SCHEMES


def _recv_exact(sock, n):
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise Socks5Error("SOCKS5 proxy closed connection unexpectedly")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _encode_dest_addr(dest_host, dest_port):
    host = str(dest_host or "").strip()
    if not host:
        raise Socks5Error("missing destination host for SOCKS5 CONNECT")
    port = int(dest_port)
    if not (1 <= port <= 65535):
        raise Socks5Error("destination port out of range: %d" % port)
    clean_ip = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        ip = ipaddress.ip_address(clean_ip)
    except ValueError:
        host_bytes = host.encode("idna")
        if len(host_bytes) > 255:
            raise Socks5Error("destination domain exceeds 255 bytes")
        addr_part = bytes((0x03, len(host_bytes))) + host_bytes
    else:
        if ip.version == 4:
            addr_part = bytes((0x01,)) + ip.packed
        else:
            addr_part = bytes((0x04,)) + ip.packed
    return addr_part + struct.pack("!H", port)


def create_socks5_socket(proxy_info, dest_host, dest_port,
                         timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
                         source_address=None):
    """通过 SOCKS5 代理建立到 (dest_host, dest_port) 的已连接 TCP socket。"""
    if isinstance(proxy_info, str):
        proxy_info = parse_socks5_url(proxy_info)
    if not isinstance(proxy_info, dict) or not proxy_info.get("host"):
        raise Socks5Error("invalid SOCKS5 proxy configuration")

    user = str(proxy_info.get("user") or "")
    password = str(proxy_info.get("password") or "")
    has_creds = bool(user or password)
    methods = bytes((0x00, 0x02)) if has_creds else bytes((0x00,))

    sock = None
    try:
        sock = socket.create_connection(
            (proxy_info["host"], int(proxy_info["port"])),
            timeout=timeout,
            source_address=source_address,
        )
        # 1) RFC 1928 method negotiation
        sock.sendall(bytes((0x05, len(methods))) + methods)
        ver, chosen = _recv_exact(sock, 2)
        if ver != 0x05:
            raise Socks5Error("unexpected SOCKS version in greeting: %d" % ver)
        if chosen == 0xFF:
            raise Socks5Error("SOCKS5 proxy rejected all authentication methods")
        if chosen not in methods:
            raise Socks5Error("SOCKS5 proxy selected unsupported auth method: %d" % chosen)

        # 2) RFC 1929 username/password sub-negotiation
        if chosen == 0x02:
            u_bytes = user.encode("utf-8")
            p_bytes = password.encode("utf-8")
            if len(u_bytes) > 255 or len(p_bytes) > 255:
                raise Socks5Error("SOCKS5 username or password exceeds 255 bytes")
            sock.sendall(
                bytes((0x01, len(u_bytes))) + u_bytes
                + bytes((len(p_bytes),)) + p_bytes
            )
            auth_ver, auth_status = _recv_exact(sock, 2)
            if auth_ver != 0x01 or auth_status != 0x00:
                raise Socks5Error("SOCKS5 username/password authentication failed")

        # 3) RFC 1928 CONNECT request (always remote-resolve domains via ATYP=0x03)
        addr_payload = _encode_dest_addr(dest_host, dest_port)
        sock.sendall(bytes((0x05, 0x01, 0x00)) + addr_payload)
        rep_ver, rep_code, _rsv, atyp = _recv_exact(sock, 4)
        if rep_ver != 0x05:
            raise Socks5Error("unexpected SOCKS version in reply: %d" % rep_ver)
        if atyp == 0x01:
            _recv_exact(sock, 4 + 2)
        elif atyp == 0x04:
            _recv_exact(sock, 16 + 2)
        elif atyp == 0x03:
            dlen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, dlen + 2)
        else:
            raise Socks5Error("unsupported SOCKS5 reply ATYP: %d" % atyp)

        if rep_code != 0x00:
            detail = _REP_ERRORS.get(rep_code, "error code %d" % rep_code)
            raise Socks5Error("SOCKS5 CONNECT failed: %s" % detail)
        return sock
    except Exception:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
        raise


class Socks5HTTPConnection(http.client.HTTPConnection):
    """HTTPConnection routed through a SOCKS5 proxy."""

    def __init__(self, host, port=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
                 source_address=None, blocksize=8192, proxy_info=None):
        super().__init__(host, port=port, timeout=timeout,
                         source_address=source_address, blocksize=blocksize)
        self._proxy_info = proxy_info

    def connect(self):
        self.sock = create_socks5_socket(
            self._proxy_info,
            self.host,
            self.port,
            timeout=self.timeout,
            source_address=self.source_address,
        )
        if self._tunnel_host:
            self._tunnel()


class Socks5HTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection routed through a SOCKS5 proxy (TLS SNI/verification preserved)."""

    def __init__(self, host, port=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
                 source_address=None, *, context=None, blocksize=8192,
                 proxy_info=None):
        super().__init__(host, port=port, timeout=timeout,
                         source_address=source_address, context=context,
                         blocksize=blocksize)
        self._proxy_info = proxy_info

    def connect(self):
        raw_sock = create_socks5_socket(
            self._proxy_info,
            self.host,
            self.port,
            timeout=self.timeout,
            source_address=self.source_address,
        )
        try:
            self.sock = self._context.wrap_socket(
                raw_sock,
                server_hostname=self.host,
            )
        except Exception:
            try:
                raw_sock.close()
            except Exception:
                pass
            raise


class Socks5HTTPHandler(urllib.request.HTTPHandler):
    """urllib HTTPHandler bound to one SOCKS5 proxy."""

    def __init__(self, proxy_info, debuglevel=0):
        super().__init__(debuglevel=debuglevel)
        self._proxy_info = proxy_info

    def http_open(self, req):
        return self.do_open(
            lambda host, **kw: Socks5HTTPConnection(
                host, proxy_info=self._proxy_info, **kw),
            req,
        )


class Socks5HTTPSHandler(urllib.request.HTTPSHandler):
    """urllib HTTPSHandler bound to one SOCKS5 proxy."""

    def __init__(self, proxy_info, debuglevel=0, context=None):
        super().__init__(debuglevel=debuglevel, context=context)
        self._proxy_info = proxy_info

    def https_open(self, req):
        return self.do_open(
            lambda host, **kw: Socks5HTTPSConnection(
                host, proxy_info=self._proxy_info, **kw),
            req,
            context=self._context,
        )


def build_opener(proxy="", extra_handlers=(), context=None):
    """为 http(s):// 或 socks5(h):// 代理构造 urllib opener；空串返回直连 opener。"""
    raw = str(proxy or "").strip()
    handlers = list(extra_handlers or ())
    if not raw:
        return urllib.request.build_opener(urllib.request.ProxyHandler({}), *handlers)
    info = parse_socks5_url(raw)
    if info is not None:
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            Socks5HTTPHandler(info),
            Socks5HTTPSHandler(info, context=context),
            *handlers,
        )
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": raw, "https": raw}),
        *handlers,
    )

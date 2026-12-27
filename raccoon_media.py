# -*- coding: utf-8 -*-
"""改图入参里的「公网图片 URL」归一化。

`raccoon_client._decode_image_input()` 遇到 `http(s)://` 入参时会调
`resolve_input_image()`，把远程图片下载下来编成 `data:<mime>;base64,...`，
因为上游只接受内联图。

三条硬规则（从 workbuddy2api-hub 的 `wb_media_client.py` 移植，语义不变）：

1. **只接受 http/https**——本地路径与裸文件一律拒绝。
2. **禁跟随 3xx**——跟随重定向是 SSRF 的标准绕过方式。
3. **目标必须是公网地址**——网关可能监听在 LAN 上，`image:
   "http://192.168.1.10:8080/admin"` 会把网关变成内网扫描器。

体积按解码后的字节数算（base64 比原始字节长约 4/3，拿字符串长度比会把一张
合法的 6 MB 图误判成超限）。
"""

import base64
import http.client
import ipaddress
import os
import socket
import urllib.parse

MAX_INPUT_IMAGE_BYTES = 8 * 1024 * 1024
# 改图请求所有输入图（解码后）的总字节上限：默认 12 MB，可用
# RACCOON_MAX_TOTAL_INPUT_IMAGE_BYTES 调整（407MB 小机上防 3×8MB 并发改图 OOM）。
DEFAULT_MAX_TOTAL_INPUT_IMAGE_BYTES = 12 * 1024 * 1024
INPUT_IMAGE_TIMEOUT_SECONDS = 30
_INPUT_READ_CEILING = MAX_INPUT_IMAGE_BYTES + 1024

# CGNAT（运营商级 NAT）不是公网可达地址，ipaddress 默认不当它是 private
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

_MIME_BY_EXTENSION = {
    ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
    ".gif": "image/gif", ".webp": "image/webp", ".bmp": "image/bmp",
}


def _bad_request(message):
    # 延迟 import：raccoon_client 只在函数内 import 本模块，反向模块级 import 安全。
    import raccoon_client
    return raccoon_client.RaccoonBadRequest(message)


def is_public_ip(text):
    try:
        address = ipaddress.ip_address(str(text).split("%")[0])
    except ValueError:
        return False
    # IPv4-mapped / 6to4：先还原成内嵌的 IPv4 再判，否则 ::ffff:100.64.0.1 会漏过去
    for attr in ("ipv4_mapped", "sixtofour"):
        inner = getattr(address, attr, None)
        if inner is not None:
            address = inner
            break
    if address.version == 4 and address in _CGNAT_NET:
        return False
    return not (address.is_private or address.is_loopback or address.is_link_local
                or address.is_reserved or address.is_multicast
                or address.is_unspecified)


def _validated_target(url, label="输入图"):
    """解析并校验目标；返回 (parsed, port, 已校验的 IP)。

    返回的 IP 就是随后建连用的地址：校验与下载必须是同一次 DNS 解析，
    否则短 TTL 的 DNS rebinding（第一次公网、第二次 127.0.0.1）能把校验绕过去。
    """
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise _bad_request(
            "%s URL 只支持 http/https（给定 %s）：本网关不接受本地文件，"
            "请先把素材放到公网 http(s) 地址" % (label, parsed.scheme))
    host = parsed.hostname
    if not host:
        raise _bad_request("%s URL 没有主机名：%s" % (label, url))
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except Exception as exc:
        raise _bad_request("%s URL 解析失败（%s）：%s" % (label, host, exc))
    if not infos:
        raise _bad_request("%s URL 解析不到地址：%s" % (label, host))
    addresses = [info[4][0] for info in infos]
    for address in addresses:
        if not is_public_ip(address):
            raise _bad_request(
                "%s URL 指向非公网地址 %s，已拒绝（防 SSRF）：%s"
                % (label, address, url))
    return parsed, port, addresses[0]


def assert_public_url(url, label="输入图"):
    """校验 http(s) URL 指向公网地址；不合法直接抛 RaccoonBadRequest。"""
    _validated_target(url, label)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """连到已校验的 IP，不再做第二次 DNS 解析（防 DNS rebinding）。"""

    def __init__(self, host, port, connect_ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self._connect_ip = connect_ip

    def connect(self):
        self.sock = socket.create_connection((self._connect_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """同上；TLS 仍按主机名做 SNI 与证书校验，只是 TCP 连到钉住的 IP。"""

    def __init__(self, host, port, connect_ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self._connect_ip = connect_ip

    def connect(self):
        sock = socket.create_connection((self._connect_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def sniff_image_mime(data, fallback="image/png"):
    """按魔数嗅探图片类型；认不出来兜底 png，让上游先试一次。"""
    if len(data) >= 4 and data[:4] == b"\x89PNG":
        return "image/png"
    if len(data) >= 3 and data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if len(data) >= 4 and data[:4] == b"GIF8":
        return "image/gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if len(data) >= 2 and data[:2] == b"BM":
        return "image/bmp"
    return fallback


def _mime_for_url(url):
    path = urllib.parse.urlsplit(url).path.lower()
    dot = path.rfind(".")
    if dot < 0:
        return None
    return _MIME_BY_EXTENSION.get(path[dot:])


def max_total_input_image_bytes():
    """改图输入图总字节上限；环境变量可覆盖，非法值回落默认 12 MB。"""
    raw = os.environ.get("RACCOON_MAX_TOTAL_INPUT_IMAGE_BYTES")
    if raw:
        try:
            value = int(str(raw).strip())
            if value > 0:
                return value
        except ValueError:
            pass
    return DEFAULT_MAX_TOTAL_INPUT_IMAGE_BYTES


def assert_total_input_image_bytes(total, limit=None):
    limit = max_total_input_image_bytes() if limit is None else int(limit)
    if total > limit:
        raise _bad_request(
            "输入图总大小 %.1f MB，超过 %.0f MB 上限（RACCOON_MAX_TOTAL_INPUT_IMAGE_BYTES）"
            % (total / 1048576.0, limit / 1048576.0))


def _assert_input_image_bytes(byte_length, source="输入图"):
    if byte_length <= 0:
        raise _bad_request("%s是空文件" % source)
    if byte_length > MAX_INPUT_IMAGE_BYTES:
        raise _bad_request("%s %.1f MB，超过 %.0f MB 上限"
                           % (source, byte_length / 1048576.0,
                              MAX_INPUT_IMAGE_BYTES / 1048576.0))


def decoded_base64_length(text):
    body = str(text or "").partition(",")[2] if str(text or "").startswith("data:") \
        else str(text or "")
    body = body.strip()
    if not body:
        return 0
    pad = body.count("=")
    return max(0, (len(body) * 3) // 4 - pad)


def _read_input_image(url, timeout=INPUT_IMAGE_TIMEOUT_SECONDS):
    parsed, port, addr = _validated_target(url)
    host = parsed.hostname
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    if parsed.scheme == "https":
        conn = _PinnedHTTPSConnection(host, port, addr, timeout)
    else:
        conn = _PinnedHTTPConnection(host, port, addr, timeout)
    try:
        # http.client 天然不跟随 3xx；Host 头由它按 host[:port] 自动补
        conn.request("GET", path, headers={"Accept": "image/*,*/*",
                                          "Connection": "close"})
        response = conn.getresponse()
        status = response.status
        if 300 <= status < 400:
            raise _bad_request("输入图 URL 返回重定向（HTTP %d），已拒绝跟随：%s"
                               % (status, url))
        if status >= 400:
            raise _bad_request("下载输入图失败（HTTP %d）：%s" % (status, url))
        declared = response.getheader("Content-Length")
        if declared is not None:
            try:
                if int(declared) > _INPUT_READ_CEILING:
                    raise _bad_request(
                        "输入图 %.1f MB，超过 %.0f MB 上限"
                        % (int(declared) / 1048576.0,
                           MAX_INPUT_IMAGE_BYTES / 1048576.0))
            except ValueError:
                pass
        data = response.read(_INPUT_READ_CEILING + 1)
        content_type = response.getheader("Content-Type")
    except Exception as exc:
        import raccoon_client
        if isinstance(exc, raccoon_client.RaccoonBadRequest):
            raise
        raise _bad_request("下载输入图失败：%s" % (exc,))
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass
    return data, content_type


def resolve_input_image(value, timeout=INPUT_IMAGE_TIMEOUT_SECONDS):
    """把客户端给的输入图归一成上游唯一接受的 data URL。

    - `data:image/*;base64,...` → 校验解码后体积，原样返回
    - 公网 `http(s)://`        → 校验公网地址、禁跟随重定向，下载后编成 data URL
    - 其它（含本地路径）        → 报错并说明原因
    """
    text = str(value or "").strip()
    if text.startswith("data:"):
        _assert_input_image_bytes(decoded_base64_length(text), "输入图（内联 data URL）")
        return text
    if not (text.startswith("http://") or text.startswith("https://")):
        raise _bad_request("输入图只支持 data URL 或公网 http(s) 地址：%s" % text[:120])
    data, content_type = _read_input_image(text, timeout)
    _assert_input_image_bytes(len(data), "输入图（%s）" % text)
    declared = (content_type or "").split(";")[0].strip().lower()
    mime = declared if declared.startswith("image/") else (
        _mime_for_url(text) or sniff_image_mime(data))
    return "data:%s;base64,%s" % (mime, base64.b64encode(data).decode("ascii"))


# ---------------------------------------------------------------------------
# OpenAI `/v1/images/edits` 的 multipart/form-data 解析（RFC 7578）
# 从 workbuddy2api-hub 的 `wb_media.py` 移植，报错类型换成本项目的 RaccoonBadRequest。
# ---------------------------------------------------------------------------

import re as _re

_DISP_NAME_RE = _re.compile(r'(?:^|;)\s*name=(?:"([^"]*)"|([^;\s]*))', _re.I)
_DISP_FILE_RE = _re.compile(r'(?:^|;)\s*filename=(?:"([^"]*)"|([^;\s]*))', _re.I)


def _multipart_boundary(content_type):
    for param in str(content_type or "").split(";")[1:]:
        key, sep, val = param.strip().partition("=")
        if sep and key.strip().lower() == "boundary":
            return val.strip().strip('"')
    return ""


def _mime_for_filename(filename):
    text = str(filename or "").strip().lower()
    dot = text.rfind(".")
    if dot < 0:
        return None
    return _MIME_BY_EXTENSION.get(text[dot:])


def _iter_multipart_parts(body, content_type):
    """解析 multipart/form-data，产出 (field, filename_or_None, mime, data)。

    索引扫描原始 body（bytes.find + 偏移），不 `split` 整段，也不逐 part 复制
    载荷：data 是原始 body 上的 memoryview 切片（零拷贝，生命周期跟随 body）。
    """
    boundary = _multipart_boundary(content_type)
    if not boundary:
        raise _bad_request("multipart/form-data 缺少 boundary")
    separator = b"--" + boundary.encode("latin-1", "replace")
    raw = bytes(body or b"")
    total_len = len(raw)
    pos = raw.find(separator)
    if pos < 0:
        return
    pos += len(separator)
    view = None
    while pos <= total_len:
        end = raw.find(separator, pos)
        if end < 0:
            end = total_len
        start = pos
        pos = end + len(separator)
        if start + 2 <= end and raw.startswith(b"--", start):
            break
        if start + 2 <= end and raw[start:start + 2] == b"\r\n":
            start += 2
        elif start < end and raw[start:start + 1] == b"\n":
            start += 1
        if end - 2 >= start and raw[end - 2:end] == b"\r\n":
            end -= 2
        elif end - 1 >= start and raw[end - 1:end] == b"\n":
            end -= 1
        split_at = raw.find(b"\r\n\r\n", start, end)
        sep_len = 4
        if split_at < 0:
            split_at = raw.find(b"\n\n", start, end)
            sep_len = 2
            if split_at < 0:
                continue
        head = raw[start:split_at]
        header_lines = head.split(b"\r\n" if sep_len == 4 else b"\n")
        headers = {}
        for line in header_lines:
            if b":" not in line:
                continue
            name, value = line.split(b":", 1)
            headers[name.strip().lower()] = value.strip()
        disposition = headers.get(b"content-disposition", b"").decode("utf-8", "replace")
        m_name = _DISP_NAME_RE.search(disposition)
        field = (m_name.group(1) if m_name.group(1) is not None
                 else m_name.group(2)) if m_name else ""
        if not field:
            continue
        m_file = _DISP_FILE_RE.search(disposition)
        filename = (m_file.group(1) if m_file.group(1) is not None
                    else m_file.group(2)) if m_file else None
        part_type = headers.get(b"content-type", b"").decode(
            "latin-1", "replace").split(";")[0].strip().lower()
        if part_type == "image/jpg":
            part_type = "image/jpeg"
        if view is None:
            view = memoryview(raw)
        yield field, filename, part_type, view[split_at + sep_len:end]


def parse_edit_multipart(body, content_type):
    """把 OpenAI `/v1/images/edits` 的 multipart 转成标准 payload 字典。

    - `image` / `image[]` 文件部分校验 8 MB 上限后**直接保留原始字节**（bytes-like
      memoryview，零拷贝、不再 base64 往返，总字节受 RACCOON_MAX_TOTAL_INPUT_IMAGE_BYTES
      约束），下游 `_decode_image_input` 原生接受；
      纯文本 URL / data URL 部分保留原文，交给下游 SSRF / 格式校验。
    - 文本表单字段（`prompt` / `model` / `size` / `n` / `response_format` 等）按 UTF-8 解码。
    """
    payload = {}
    images = []
    total_image_bytes = 0
    for field, filename, part_type, data in _iter_multipart_parts(body, content_type):
        if field in ("image", "image[]"):
            magic = sniff_image_mime(data, fallback=None)
            if filename is None and magic is None and part_type in ("", "text/plain"):
                text = bytes(data).decode("utf-8", "replace").strip()
                if not text:
                    raise _bad_request("multipart 中的输入图不能为空")
                if text.startswith("data:"):
                    total_image_bytes += decoded_base64_length(text)
                    assert_total_input_image_bytes(total_image_bytes)
                images.append(text)
            else:
                _assert_input_image_bytes(len(data), "输入图（multipart %s）" % field)
                total_image_bytes += len(data)
                assert_total_input_image_bytes(total_image_bytes)
                # 直接保留原始图片字节（memoryview），不再 base64 编码后再解码往返
                images.append(data)
        elif filename is not None or (part_type and not part_type.startswith("text/")):
            # 忽略额外的二进制附件（如 OpenAI mask），避免把原始字节解码成乱码字段。
            continue
        else:
            payload[field] = bytes(data).decode("utf-8", "replace")
    if images:
        payload["image"] = images
    return payload

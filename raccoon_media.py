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
import ipaddress
import socket
import urllib.error
import urllib.parse
import urllib.request

MAX_INPUT_IMAGE_BYTES = 8 * 1024 * 1024
INPUT_IMAGE_TIMEOUT_SECONDS = 30
_INPUT_READ_CEILING = MAX_INPUT_IMAGE_BYTES + 1024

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
    return not (address.is_private or address.is_loopback or address.is_link_local
                or address.is_reserved or address.is_multicast
                or address.is_unspecified)


def assert_public_url(url, label="输入图"):
    """校验 http(s) URL 指向公网地址；不合法直接抛 RaccoonBadRequest。"""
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
    for info in infos:
        address = info[4][0]
        if not is_public_ip(address):
            raise _bad_request(
                "%s URL 指向非公网地址 %s，已拒绝（防 SSRF）：%s"
                % (label, address, url))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """禁掉 3xx 跟随。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _no_redirect_opener():
    return urllib.request.build_opener(_NoRedirect)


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
    assert_public_url(url)
    request = urllib.request.Request(url, method="GET")
    try:
        with _no_redirect_opener().open(request, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            if status >= 300:
                raise _bad_request(
                    "输入图 URL 返回了重定向或错误（HTTP %d），已拒绝跟随：%s"
                    % (status, url))
            declared = response.headers.get("Content-Length")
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
            content_type = response.headers.get("Content-Type")
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            raise _bad_request("输入图 URL 返回重定向（HTTP %d），已拒绝跟随：%s"
                               % (exc.code, url))
        raise _bad_request("下载输入图失败（HTTP %d）：%s" % (exc.code, url))
    except Exception as exc:
        import raccoon_client
        if isinstance(exc, raccoon_client.RaccoonBadRequest):
            raise
        raise _bad_request("下载输入图失败：%s" % (exc,))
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
    """解析 multipart/form-data，产出 (field, filename_or_None, mime, bytes)。"""
    boundary = _multipart_boundary(content_type)
    if not boundary:
        raise _bad_request("multipart/form-data 缺少 boundary")
    separator = b"--" + boundary.encode("latin-1", "replace")
    raw = bytes(body or b"")
    for part in raw.split(separator)[1:]:
        if part.startswith(b"--"):
            break
        if part.startswith(b"\r\n"):
            part = part[2:]
        elif part.startswith(b"\n"):
            part = part[1:]
        if part.endswith(b"\r\n"):
            part = part[:-2]
        elif part.endswith(b"\n"):
            part = part[:-1]
        if b"\r\n\r\n" in part:
            head, data = part.split(b"\r\n\r\n", 1)
            header_lines = head.split(b"\r\n")
        elif b"\n\n" in part:
            head, data = part.split(b"\n\n", 1)
            header_lines = head.split(b"\n")
        else:
            continue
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
        yield field, filename, part_type, data


def parse_edit_multipart(body, content_type):
    """把 OpenAI `/v1/images/edits` 的 multipart 转成标准 payload 字典。

    - `image` / `image[]` 文件部分校验 8 MB 上限并编码为 `data:image/*;base64,...`；
      纯文本 URL / data URL 部分保留原文，交给下游 SSRF / 格式校验。
    - 文本表单字段（`prompt` / `model` / `size` / `n` / `response_format` 等）按 UTF-8 解码。
    """
    payload = {}
    images = []
    for field, filename, part_type, data in _iter_multipart_parts(body, content_type):
        if field in ("image", "image[]"):
            magic = sniff_image_mime(data, fallback=None)
            if filename is None and magic is None and part_type in ("", "text/plain"):
                text = data.decode("utf-8", "replace").strip()
                if not text:
                    raise _bad_request("multipart 中的输入图不能为空")
                images.append(text)
            else:
                _assert_input_image_bytes(len(data), "输入图（multipart %s）" % field)
                mime = (magic or (part_type if part_type.startswith("image/") else None)
                        or _mime_for_filename(filename) or "image/png")
                images.append("data:%s;base64,%s"
                              % (mime, base64.b64encode(data).decode("ascii")))
        elif filename is not None or (part_type and not part_type.startswith("text/")):
            # 忽略额外的二进制附件（如 OpenAI mask），避免把原始字节解码成乱码字段。
            continue
        else:
            payload[field] = data.decode("utf-8", "replace")
    if images:
        payload["image"] = images
    return payload

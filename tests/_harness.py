# -*- coding: utf-8 -*-
"""测试公用装置：隔离数据目录、假上游、网关进程内启动、HTTP/SSE 小工具。

只依赖标准库。所有套件都从这里取环境，避免各自手写临时目录与上游打桩。
"""

import atexit
import json
import os
import sys
import tempfile
import threading
import urllib.error
import urllib.request

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS_DIR)
for _path in (ROOT, TESTS_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import _fake_raccoon as fake  # noqa: E402


def modules():
    """延迟导入项目模块（必须在设置好数据目录环境变量之后调用）。"""
    import raccoon2api as gw
    import raccoon_client as rc
    import raccoon_settings
    return gw, rc, raccoon_settings


def new_data_dir(prefix="raccoon-test-"):
    """新建隔离数据目录并把网关/客户端指向它。"""
    tmp = tempfile.TemporaryDirectory(prefix=prefix)
    atexit.register(tmp.cleanup)
    os.environ["RACCOON_DATA_DIR"] = tmp.name
    os.environ.pop("ACCOUNTS_DIR", None)
    gw, rc, raccoon_settings = modules()
    raccoon_settings._LOAD_CACHE.clear()
    raccoon_settings._LOAD_ERRORS.clear()
    gw.DATA_DIR = tmp.name
    rc.invalidate_pool()
    return tmp


def seed_account(data_dir, uid="10086", nickname="测试号", exp_offset=7200,
                 refresh_token="rac-refresh-seed", **extra):
    """写一个可用的账号凭据（access_token 为假上游可解析的 JWT）。"""
    _, rc, _ = modules()
    auth = {
        "uid": uid,
        "nickname": nickname,
        "access_token": fake.make_jwt(uid, exp_offset=exp_offset),
        "refresh_token": refresh_token,
    }
    auth.update(extra)
    return rc.save_auth(data_dir, auth)


def enable(data_dir, **patch):
    """打开网关并写入若干设置。"""
    _, rc, _ = modules()
    patch.setdefault("enabled", True)
    return rc.save_config(data_dir, patch)


def start_upstream():
    """启动假上游并把客户端常量指向它，返回 (srv, state, base, restore)。"""
    _, rc, _ = modules()
    srv, state, base = fake.start_server()
    restore = fake.patch_raccoon_module(rc, base)
    return srv, state, base, restore


def stop_upstream(srv, restore=None):
    fake.stop_server(srv)
    if restore is not None:
        try:
            restore()
        except Exception:
            pass


def start_gateway():
    """在当前进程起一个随机端口的网关，返回 (httpd, base)。"""
    gw, _, _ = modules()
    httpd = gw.ThreadingHTTPServer(("127.0.0.1", 0), gw.Handler)
    # poll_interval 默认 0.5s：每个用例 shutdown 都要白等，整套多花几十秒
    thread = threading.Thread(target=httpd.serve_forever, daemon=True,
                              kwargs={"poll_interval": 0.02})
    thread.start()
    return httpd, "http://127.0.0.1:%d" % httpd.server_address[1]


def stop_gateway(httpd):
    try:
        httpd.shutdown()
        httpd.server_close()
    except Exception:
        pass


def call(base, method, path, body=None, headers=None, raw=None,
         content_type="application/json", timeout=30, admin_csrf=True):
    """发一个请求，返回 (status, headers, body_bytes)。

    管理面写操作默认带上 `Content-Type: application/json` + `X-Raccoon-Admin`
    （网关的 CSRF 闸门要求）；要测「缺头 / 非 JSON」的拒绝路径时传 admin_csrf=False。
    """
    url = base + path
    data = None
    hdrs = dict(headers or {})
    if admin_csrf and method == "POST" and path.startswith("/admin/"):
        hdrs.setdefault("X-Raccoon-Admin", "1")
        if raw is None:
            hdrs.setdefault("Content-Type", "application/json")
    if raw is not None:
        data = raw
        hdrs.setdefault("Content-Type", content_type)
    elif body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()


def call_json(base, method, path, body=None, headers=None, **kw):
    status, hdrs, raw = call(base, method, path, body=body, headers=headers, **kw)
    try:
        return status, hdrs, json.loads(raw.decode("utf-8") or "null")
    except Exception:
        return status, hdrs, {"_raw": raw.decode("utf-8", "replace")}


def sse_frames(raw):
    """把 SSE 字节流拆成 data 负载列表（字符串或 dict）。"""
    out = []
    text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else raw
    for block in text.replace("\r\n", "\n").split("\n\n"):
        for line in block.split("\n"):
            if not line.startswith("data:"):
                continue
            payload = line[5:].strip()
            if not payload:
                continue
            if payload == "[DONE]":
                out.append("[DONE]")
                continue
            try:
                out.append(json.loads(payload))
            except Exception:
                out.append(payload)
    return out


def stream_text(frames):
    """从 OpenAI 兼容帧里拼出正文。"""
    parts = []
    for frame in frames:
        if not isinstance(frame, dict):
            continue
        for choice in frame.get("choices") or []:
            delta = choice.get("delta") or {}
            if delta.get("content"):
                parts.append(delta["content"])
    return "".join(parts)


def anthropic_text(frames):
    """从 Anthropic 兼容帧里拼出 text_delta 正文。"""
    parts = []
    for frame in frames:
        if not isinstance(frame, dict):
            continue
        delta = frame.get("delta") or {}
        if frame.get("type") == "content_block_delta" and delta.get("type") == "text_delta":
            parts.append(delta.get("text") or "")
    return "".join(parts)

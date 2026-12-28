#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""raccoon2api-hub —— 商汤小浣熊（Raccoon / 办公小浣熊）→ OpenAI 兼容网关。

只依赖 Python 3.9+ 标准库。单进程多线程：

    python3 raccoon2api.py                       # 127.0.0.1:8788
    python3 raccoon2api.py --host 0.0.0.0 --lan  # 局域网可见
    RACCOON_API_KEY=sk-xxx python3 raccoon2api.py

OpenAI 兼容面（Bearer API Key）
    GET  /v1/models
    POST /v1/chat/completions      stream=true / false
    POST /v1/images/generations
    POST /v1/images/edits          multipart/form-data 或 JSON

Anthropic 兼容面（同一把 Bearer API Key，纯翻译层）
    POST /v1/messages              stream=true / false
    POST /v1/messages/count_tokens 本地估算

管理面（面板会话或 `Authorization: Bearer <管理口令>`）
    GET  /                         管理面板
    POST /admin/login  /admin/logout
    GET  /admin/state              设置 + 账号总览 + 健康 + 代理槽 + 思考档位
    POST /admin/settings           保存设置
    GET  /admin/accounts  /admin/desktop/scan  /admin/usage
    POST /admin/accounts/{import,oauth/start,oauth/poll,oauth/callback,enable,
                          disable,delete,test,note,tasks,credits,checkin,
                          set-all,proxy,clear-cooldown,bind-device}
    POST /admin/{test,keepalive,credits/refresh,models/refresh,desktop/import}
    GET  /auth/callback            小浣熊 OAuth 浏览器环回（靠 state 匹配会话）

数据目录（`RACCOON_DATA_DIR`，默认 `./data`）
    settings.json                  设置（含 `raccoon` 子对象）
    raccoon/<uid>.json             账号凭据（0600）
    raccoon/state.json             池状态
    usage.jsonl                    请求流水
"""

import argparse
import base64
import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import socket
import socketserver
import sys
import threading
import time
import urllib.parse

import raccoon_anthropic as ra
import raccoon_client as rc
import raccoon_compact_guard as rcg
import raccoon_loopguard
import raccoon_media
import raccoon_settings
import raccoon_sse
import raccoon_stay

VERSION = "1.0.0"


def guard_stream(stream, body, cfg):
    """伪压缩幻觉守卫：只对非压缩请求包一层帧级守卫，其余原样返回。"""
    if not rc.compact_guard_enabled(body, cfg):
        return stream
    return rcg.GuardedStream(stream)

# ---------------------------------------------------------------------------
# 运行时配置
# ---------------------------------------------------------------------------

HOST = os.environ.get("RACCOON_HOST", "127.0.0.1")
PORT = int(os.environ.get("RACCOON_PORT", "8788"))
API_KEY = os.environ.get("RACCOON_API_KEY", "").strip()
ADMIN_PASSWORD = os.environ.get("RACCOON_ADMIN_PASSWORD", "").strip()
DATA_DIR = raccoon_settings.accounts_dir()
MAX_PAYLOAD_BYTES = int(os.environ.get("RACCOON_MAX_PAYLOAD_BYTES", 16 * 1024 * 1024))
IMAGE_PAYLOAD_BYTES = int(os.environ.get("RACCOON_MAX_IMAGE_PAYLOAD_BYTES",
                                         24 * 1024 * 1024))
MAX_CONCURRENT_CHAT = int(os.environ.get("RACCOON_MAX_CONCURRENT_CHAT", "32"))
# 同时在处理的连接上限（每连接一个 handler 线程）：慢连接/连接洪泛时封顶，
# 超出的新连接直接 503 + Connection: close，不无限堆线程（可用 env 调整）。
MAX_HANDLERS = max(1, int(os.environ.get("RACCOON_MAX_HANDLERS", "96") or "96"))
# 客户端 socket 超时：慢客户端既不读也不关时，写调用最多阻塞这么久就按「客户端断开」收尾，
# 不会永久占住 handler 线程 + 账号 active_concurrent + chat 名额。
CLIENT_SOCKET_TIMEOUT = int(os.environ.get("RACCOON_CLIENT_TIMEOUT", "120"))
# 单个请求从进入 handler 到读完上游响应（流式正文）的总墙钟预算
# （含建连/首帧等待、换号 / 限流退避 / 等待名额）；到点由 RaccoonStream 抛 RaccoonTimeout(504) 收尾。
# 默认 360 > body_timeout_seconds 默认 300：正文超时两段重开在默认配置下才真正可达。
CHAT_DEADLINE_SECONDS = float(os.environ.get("RACCOON_CHAT_DEADLINE_SECONDS", "360"))
# usage.jsonl 超过这个体积就轮转成 usage.jsonl.1，避免只追加不轮转把磁盘写满。
USAGE_ROTATE_BYTES = int(os.environ.get("RACCOON_USAGE_ROTATE_BYTES", 8 * 1024 * 1024))
PANEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "panel.html")

_SESSION_SECRET = secrets.token_bytes(32)
_SESSION_TTL = 12 * 3600
#: 进程内定时任务实例（main() 启动后挂上；/admin/state 只读暴露运行态）
SCHEDULER = None
#: 免登录领取（Stay 用户脚本）的一次性票据：短 TTL、单次消费、绑定 uid；
#: /claim/bm/<ticket> 只在官方页（https://xiaohuanxiong.com）跨域读取，
#: 绝不能改成 Access-Control-Allow-Origin: *。
CLAIM_TICKET_TTL = float(os.environ.get("RACCOON_CLAIM_TICKET_TTL", "300"))
CLAIM_ORIGIN = "https://xiaohuanxiong.com"
_CLAIM_TICKETS = {}
_CLAIM_TICKETS_LOCK = threading.Lock()
_CLAIM_TICKETS_MAX = 256
_CHAT_SEM = threading.BoundedSemaphore(max(1, MAX_CONCURRENT_CHAT))
_USAGE_LOCK = threading.Lock()
# 长驻 append 句柄：不再每次 record_usage 都 open/close + 目录扫描；
# 只在路径变化 / 轮转 / 写失败时关闭重开。大小由内存计数维护。
_USAGE_HANDLE = None
_USAGE_HANDLE_PATH = ""
_USAGE_HANDLE_SIZE = 0
# /admin/login 失败限流：单 IP 10 次 / 10 分钟，全局 100 次 / 10 分钟；
# 超限 429 + Retry-After；成功登录清该 IP 失败记录；表上限 4096 条防膨胀。
LOGIN_FAIL_LIMIT = 10
LOGIN_FAIL_GLOBAL_LIMIT = 100
LOGIN_FAIL_WINDOW = 600.0
LOGIN_FAIL_MAX_IPS = 4096
_LOGIN_LOCK = threading.Lock()
_LOGIN_FAILS = {}                 # ip -> [window_start, count]
_LOGIN_FAILS_GLOBAL = [0.0, 0]    # [window_start, count]

# 反代转发头：带任一即视为「经过反代」，不能再享受环回免鉴权
_PROXY_FORWARD_HEADERS = ("X-Forwarded-For", "X-Real-IP", "Forwarded", "CF-Connecting-IP")
# 管理面写操作的 CSRF 头：跨站表单无法设置自定义头
_ADMIN_CSRF_HEADER = "X-Raccoon-Admin"
# 管理面 POST 中「未启用」时也放行的入口（否则无法从零开始配置）
_ADMIN_OPEN_PATHS = ("/admin/test", "/admin/desktop/import", "/admin/accounts/import",
                     "/admin/accounts/oauth/start", "/admin/accounts/oauth/poll",
                     "/admin/accounts/oauth/callback", "/admin/settings")
# Stay 脚本 GATEWAY 来源校验：env 覆盖必须形如 http(s)://hostname[:port]
_ORIGIN_OVERRIDE_RE = re.compile(r"^(https?)://(.+)$")
_HOST_HEADER_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]]+$")


def _valid_host_header(host):
    """Host 必须是 hostname[:port] 或 [ipv6][:port] 形态（防畸形值落进脚本）。"""
    text = str(host or "")
    if not text or len(text) > 255 or not _HOST_HEADER_RE.match(text):
        return False
    try:
        parsed = urllib.parse.urlsplit("http://" + text)
        _ = parsed.port  # 端口非法/越界时抛 ValueError
    except ValueError:
        return False
    return bool(parsed.hostname)


class _LiveUsage(object):
    """进程内 60 秒环形桶：RPM / TPM / 当前并发。不读日志、不带账号标识。"""

    WINDOW = 60

    def __init__(self):
        self._lock = threading.Lock()
        self._slots = [None] * self.WINDOW
        self._active = 0

    def add_completed(self, tokens):
        count = max(0, int(tokens or 0))
        now = int(time.monotonic())
        with self._lock:
            slot = self._slots[now % self.WINDOW]
            if not slot or slot[0] != now:
                slot = self._slots[now % self.WINDOW] = [now, 0, 0]
            slot[1] += 1
            slot[2] += count

    def chat_delta(self, delta):
        with self._lock:
            self._active = max(0, self._active + delta)

    def snapshot(self):
        now = int(time.monotonic())
        with self._lock:
            recent = [b for b in self._slots if b and 0 <= now - b[0] < self.WINDOW]
            return {
                "rpm": sum(b[1] for b in recent),
                "tpm": sum(b[2] for b in recent),
                "active_chats": self._active,
                "chat_limit": MAX_CONCURRENT_CHAT,
            }


_LIVE = _LiveUsage()


def _enter_chat():
    """占一个对话名额；没占到返回 False，由调用方回 503。"""
    if not _CHAT_SEM.acquire(timeout=30):
        return False
    _LIVE.chat_delta(1)
    return True


def _leave_chat():
    _LIVE.chat_delta(-1)
    try:
        _CHAT_SEM.release()
    except ValueError:
        pass


def _login_fail_retry_after(ip, now=None):
    """返回该 IP / 全局还需等待的秒数；0 表示未达上限。"""
    now = time.time() if now is None else now
    with _LOGIN_LOCK:
        win = _LOGIN_FAILS.get(ip)
        if win and now - win[0] >= LOGIN_FAIL_WINDOW:
            _LOGIN_FAILS.pop(ip, None)
            win = None
        g = _LOGIN_FAILS_GLOBAL
        if now - g[0] >= LOGIN_FAIL_WINDOW:
            g[0], g[1] = now, 0
        wait = 0.0
        if win and win[1] >= LOGIN_FAIL_LIMIT:
            wait = max(wait, LOGIN_FAIL_WINDOW - (now - win[0]))
        if g[1] >= LOGIN_FAIL_GLOBAL_LIMIT:
            wait = max(wait, LOGIN_FAIL_WINDOW - (now - g[0]))
        return max(1, int(wait + 0.999)) if wait > 0 else 0


def _record_login_failure(ip, now=None):
    now = time.time() if now is None else now
    with _LOGIN_LOCK:
        win = _LOGIN_FAILS.get(ip)
        if win is None or now - win[0] >= LOGIN_FAIL_WINDOW:
            if win is None and len(_LOGIN_FAILS) >= LOGIN_FAIL_MAX_IPS:
                for key in [k for k, v in _LOGIN_FAILS.items()
                            if now - v[0] >= LOGIN_FAIL_WINDOW]:
                    _LOGIN_FAILS.pop(key, None)
                while len(_LOGIN_FAILS) >= LOGIN_FAIL_MAX_IPS:
                    _LOGIN_FAILS.pop(next(iter(_LOGIN_FAILS)), None)
            win = _LOGIN_FAILS[ip] = [now, 0]
        win[1] += 1
        g = _LOGIN_FAILS_GLOBAL
        if now - g[0] >= LOGIN_FAIL_WINDOW:
            g[0], g[1] = now, 0
        g[1] += 1


def _clear_login_failures(ip):
    with _LOGIN_LOCK:
        _LOGIN_FAILS.pop(ip, None)


def log(message):
    if os.environ.get("RACCOON_QUIET", "").strip().lower() in ("1", "true", "yes", "on"):
        return
    sys.stderr.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), message))
    sys.stderr.flush()


# ---------------------------------------------------------------------------
# 面板会话
# ---------------------------------------------------------------------------

def _session_token():
    payload = json.dumps({"exp": int(time.time()) + _SESSION_TTL,
                          "n": secrets.token_hex(8)}).encode("utf-8")
    body = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    sig = hmac.new(_SESSION_SECRET, body.encode("ascii"), hashlib.sha256).hexdigest()
    return "%s.%s" % (body, sig)


def _session_valid(token):
    try:
        body, _, sig = str(token or "").partition(".")
        if not body or not sig:
            return False
        expect = hmac.new(_SESSION_SECRET, body.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect, sig):
            return False
        pad = "=" * (-len(body) % 4)
        data = json.loads(base64.urlsafe_b64decode(body + pad).decode("utf-8"))
        return int(data.get("exp") or 0) > time.time()
    except Exception:
        return False


def _cookie_value(headers, name):
    raw = headers.get("Cookie") or ""
    for part in raw.split(";"):
        key, _, val = part.strip().partition("=")
        if key == name:
            return val
    return ""


# ---------------------------------------------------------------------------
# 请求流水（usage.jsonl）
# ---------------------------------------------------------------------------

def usage_path():
    return os.path.join(DATA_DIR, "usage.jsonl")


def _close_usage_handle_locked():
    global _USAGE_HANDLE, _USAGE_HANDLE_PATH, _USAGE_HANDLE_SIZE
    handle = _USAGE_HANDLE
    _USAGE_HANDLE = None
    _USAGE_HANDLE_PATH = ""
    _USAGE_HANDLE_SIZE = 0
    if handle is not None:
        try:
            handle.close()
        except Exception:  # noqa: BLE001
            pass


def _usage_handle_locked(path):
    """取当前路径的长驻 append 句柄；路径变化或首次时打开并读取当前大小。"""
    global _USAGE_HANDLE, _USAGE_HANDLE_PATH, _USAGE_HANDLE_SIZE
    if _USAGE_HANDLE is not None and _USAGE_HANDLE_PATH == path:
        return _USAGE_HANDLE
    _close_usage_handle_locked()
    try:
        size = os.path.getsize(path)
    except OSError:
        size = 0
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    _USAGE_HANDLE = os.fdopen(fd, "ab", buffering=0)
    _USAGE_HANDLE_PATH = path
    _USAGE_HANDLE_SIZE = size
    return _USAGE_HANDLE


def record_usage(entry):
    global _USAGE_HANDLE_SIZE
    try:
        if not os.path.isdir(DATA_DIR):
            os.makedirs(DATA_DIR, exist_ok=True)
        line = json.dumps(entry, ensure_ascii=False)
        payload = (line + "\n").encode("utf-8")
        with _USAGE_LOCK:
            path = usage_path()
            handle = _usage_handle_locked(path)
            if _USAGE_HANDLE_SIZE >= USAGE_ROTATE_BYTES:
                _rotate_usage_locked(path)
                handle = _usage_handle_locked(path)
            try:
                handle.write(payload)
            except Exception:
                _close_usage_handle_locked()
                raise
            _USAGE_HANDLE_SIZE += len(payload)
    except Exception as exc:
        log("usage 写入失败：%s" % exc)
    if isinstance(entry, dict) and entry.get("kind") == "chat" and not entry.get("error"):
        usage = entry.get("usage") if isinstance(entry.get("usage"), dict) else {}
        try:
            tokens = int(usage.get("total_tokens") or 0)
        except (TypeError, ValueError):
            tokens = 0
        _LIVE.add_completed(tokens)


def _rotate_usage_locked(path):
    """超过 USAGE_ROTATE_BYTES 就把当前文件改名成 `<path>.1`（覆盖上一份）。"""
    global _USAGE_HANDLE_SIZE
    if _USAGE_HANDLE is not None and _USAGE_HANDLE_PATH == path:
        size = _USAGE_HANDLE_SIZE
    else:
        try:
            size = os.path.getsize(path)
        except OSError:
            return False
    if size < USAGE_ROTATE_BYTES:
        return False
    if _USAGE_HANDLE is not None and _USAGE_HANDLE_PATH == path:
        _close_usage_handle_locked()
    try:
        os.replace(path, path + ".1")
    except OSError as exc:
        log("usage 轮转失败：%s" % exc)
        return False
    _USAGE_HANDLE_SIZE = 0
    return True


USAGE_READ_LIMIT_MAX = 2000


def _usage_int(value):
    """把 usage 里的数值字段安全转 int；畸形值（None/字符串/对象/NaN）记 0。"""
    if isinstance(value, bool):
        return 0
    try:
        return int(value or 0)
    except (TypeError, ValueError, OverflowError):
        return 0


def _usage_status(row):
    """行状态码安全转换；缺失/畸形按 200 处理，不因单条脏数据让用量页 500。"""
    value = row.get("status", 200)
    if isinstance(value, bool) or value is None:
        return 200
    if isinstance(value, (int, float)):
        return int(value)
    try:
        return int(str(value).strip())
    except (TypeError, ValueError, OverflowError):
        return 200


def read_usage(limit=200):
    """读尾部 limit 行：只 seek 文件末尾附近，不把整个文件解析成 list。"""
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 200
    limit = min(max(1, limit), USAGE_READ_LIMIT_MAX)
    path = usage_path()
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            pos = fh.tell()
            data = b""
            while pos > 0:
                step = min(65536, pos)
                pos -= step
                fh.seek(pos)
                data = fh.read(step) + data
                if data.count(b"\n") > limit:
                    break
            if pos > 0:
                # 不是从文件头读起的：第一行可能被截断，丢掉
                cut = data.find(b"\n")
                data = data[cut + 1:] if cut >= 0 else b""
    except FileNotFoundError:
        return []
    rows = []
    for line in data.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows[-limit:]


def usage_summary(rows):
    by_model, by_account = {}, {}
    totals = {"requests": 0, "errors": 0, "prompt_tokens": 0,
              "completion_tokens": 0, "total_tokens": 0}
    for row in (rows if isinstance(rows, list) else []):
        if not isinstance(row, dict):
            continue
        totals["requests"] += 1
        status = _usage_status(row)
        failed = status >= 400
        if failed:
            totals["errors"] += 1
        raw_usage = row.get("usage")
        usage = raw_usage if isinstance(raw_usage, dict) else {}
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            totals[key] += _usage_int(usage.get(key))
        model = str(row.get("model") or "?")
        slot = by_model.setdefault(model, {"requests": 0, "total_tokens": 0})
        slot["requests"] += 1
        slot["total_tokens"] += _usage_int(usage.get("total_tokens"))
        account = str(row.get("account") or "-")
        slot = by_account.setdefault(account, {"requests": 0, "errors": 0})
        slot["requests"] += 1
        if failed:
            slot["errors"] += 1
    return {"totals": totals, "by_model": by_model, "by_account": by_account}


# ---------------------------------------------------------------------------
# 会话亲和 key
# ---------------------------------------------------------------------------

def session_key_for(payload, headers):
    """同一个会话尽量落到同一个账号（上游有上下文缓存与并发限制）。"""
    for header in ("X-Session-Id", "X-Conversation-Id"):
        val = str(headers.get(header) or "").strip()
        if val:
            return "h:" + hashlib.sha1(val.encode("utf-8")).hexdigest()[:24]
    for key in ("user", "session_id", "conversation_id", "prompt_cache_key"):
        val = str((payload or {}).get(key) or "").strip()
        if val:
            return "p:%s:%s" % (key, hashlib.sha1(val.encode("utf-8")).hexdigest()[:24])
    messages = (payload or {}).get("messages")
    if isinstance(messages, list) and messages:
        digest = hashlib.sha1()
        count = 0
        for msg in messages[:2]:
            if isinstance(msg, dict):
                rc._update_message_digest(digest, msg.get("role"), msg.get("content"))
                count += 1
        if count:
            digest.update(("|%s" % ((payload or {}).get("model") or "")).encode(
                "utf-8", "replace"))
            return "m:" + digest.hexdigest()[:24]
    return None


# ---------------------------------------------------------------------------
# 非流式聚合
# ---------------------------------------------------------------------------

def aggregate_stream(stream, model, deadline=None):
    """把 RaccoonStream 的 OpenAI chunk 帧聚合成一条 chat.completion。"""
    content, reasoning = [], []
    tool_calls = {}
    finish_reason = None
    usage = None
    created = int(time.time())
    chunk_id = "chatcmpl-raccoon"
    for raw in stream:
        if deadline is not None and time.time() > deadline:
            raise rc.RaccoonTimeout("上游正文超时（读完正文的总预算已用尽）")
        for frame in raccoon_sse.frame_objects(raw):
            chunk_id = frame.get("id") or chunk_id
            created = int(frame.get("created") or created)
            if isinstance(frame.get("usage"), dict):
                usage = frame["usage"]
            choice, delta = raccoon_sse.choice_delta(frame)
            if choice.get("finish_reason"):
                finish_reason = choice["finish_reason"]
            if not delta:
                continue
            if isinstance(delta.get("content"), str):
                content.append(delta["content"])
            for key in ("reasoning_content", "reasoning"):
                if isinstance(delta.get(key), str):
                    reasoning.append(delta[key])
            calls = delta.get("tool_calls")
            if isinstance(calls, list):
                for call in calls:
                    if not isinstance(call, dict):
                        continue
                    idx = int(call.get("index") or 0)
                    slot = tool_calls.setdefault(idx, {
                        "index": idx, "id": "", "type": "function",
                        "function": {"name": "", "arguments": ""}})
                    if call.get("id"):
                        slot["id"] = call["id"]
                    if call.get("type"):
                        slot["type"] = call["type"]
                    fn = call.get("function")
                    if isinstance(fn, dict):
                        if fn.get("name"):
                            slot["function"]["name"] = fn["name"]
                        if isinstance(fn.get("arguments"), str):
                            slot["function"]["arguments"] += fn["arguments"]
    message = {"role": "assistant"}
    text = "".join(content)
    message["content"] = text if text else (None if tool_calls else "")
    if reasoning:
        message["reasoning_content"] = "".join(reasoning)
    if tool_calls:
        message["tool_calls"] = [tool_calls[i] for i in sorted(tool_calls)]
    out = {
        "id": chunk_id,
        "object": "chat.completion",
        "created": created,
        "model": model,
        "choices": [{
            "index": 0,
            "message": message,
            "finish_reason": finish_reason or ("tool_calls" if tool_calls else "stop"),
        }],
    }
    if usage:
        out["usage"] = usage
    return out


# ---------------------------------------------------------------------------
# 模型解析（目录非空时拒绝未知模型，避免上游静默回落）
# ---------------------------------------------------------------------------

#: 目录里常没有条目、但客户端内置默认档确实可调的模型。
MODEL_EXTRA_ALLOWED = rc.MODEL_EXTRA_ALLOWED


def resolve_model(name, cfg):
    """返回 (upstream_model, error_message)。

    上游对未知模型名不报错，会静默回落到默认模型并返回 200，客户端以为用的是自己选的模型，
    所以目录非空时直接拒绝并列出可用模型。`model_aliases` 支持精确键与 `前缀*`。
    """
    raw = str(name or "").strip()
    if not raw:
        return rc.DEFAULT_MODEL, ""
    target = raw
    aliases = cfg.get("model_aliases") if isinstance(cfg, dict) else None
    if isinstance(aliases, dict):
        if raw in aliases:
            target = str(aliases[raw]).strip() or raw
        else:
            for key, val in aliases.items():
                k = str(key)
                if k.endswith("*") and raw.lower().startswith(k[:-1].lower()):
                    target = str(val).strip() or raw
                    break
    if rc.is_image_model(target):
        return target, ""
    if not (isinstance(cfg, dict) and cfg.get("strict_models", True)):
        return target, ""
    if target == rc.DEFAULT_MODEL or target in MODEL_EXTRA_ALLOWED:
        return target, ""
    try:
        ids = rc.catalog_id_set(cfg)
    except Exception:  # noqa: BLE001 - 目录取不到就不拦
        return target, ""
    low = target.lower()
    if not ids or low in ids:
        return target, ""
    # 付费号目录模型带 `-p` 后缀、免费号不带：bare ↔ bare-p 互为别名，
    # 这里按并集放行，真正发给上游前再由接单账号目录改写成它的拼写。
    twin = low[:-2] if low.endswith("-p") else (low + "-p")
    if twin in ids:
        return target, ""
    return target, ("未知模型 %s：上游会静默回落到默认模型并返回 200，因此直接拒绝。"
                    "可用模型：%s" % (raw, ", ".join(sorted(ids)[:60])))


# ---------------------------------------------------------------------------
# 帧扫描 / 兜底 usage / 思考吃光额度
# ---------------------------------------------------------------------------

def scan_frame(raw):
    """从一帧 SSE 里取出 (content, reasoning, finish_reason, usage)；解析失败一律返回空。"""
    return raccoon_sse.scan_frame(raw)


def estimate_usage(payload, text="", reasoning=""):
    """上游没给 usage 时按文本长度估算，并标 estimated=true（不编造精确值）。"""
    try:
        prompt_chars = len(json.dumps((payload or {}).get("messages") or [],
                                      ensure_ascii=False))
    except Exception:  # noqa: BLE001
        prompt_chars = 0
    out_chars = len(text or "") + len(reasoning or "")
    prompt_tokens = max(1, prompt_chars // 3)
    completion_tokens = max(1, out_chars // 3)
    return {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
        "estimated": True,
    }


def escalated_body(body):
    """思考吃光额度时把 max_tokens 抬到 ESCALATED_MAX_TOKENS。"""
    out = dict(body or {})
    try:
        cur = int(out.get("max_tokens") or 0)
    except (TypeError, ValueError):
        cur = 0
    out["max_tokens"] = max(cur, int(rc.ESCALATED_MAX_TOKENS))
    return out


def new_guard(cfg):
    if not (isinstance(cfg, dict) and cfg.get("loop_guard", True)):
        return None
    return raccoon_loopguard.LoopGuard()


_REASONING_KEYS = ("reasoning_content", "reasoning")


def suppress_reasoning_frame(raw):
    """重试流里丢掉 reasoning 增量（客户端已经看过第一轮的思考），保留正文/工具/usage。"""
    if isinstance(raw, raccoon_sse.Frame):
        if not isinstance(raw.obj, dict):
            return raw
        new_obj, changed = raccoon_sse.strip_delta_keys(raw.obj, _REASONING_KEYS)
        if not changed:
            return raw
        out_raw = ("data: " + json.dumps(new_obj, ensure_ascii=False) + "\n\n").encode("utf-8")
        return raccoon_sse.Frame(out_raw, new_obj, raccoon_sse.KIND_DATA)
    out = []
    changed = False
    for line, frame in raccoon_sse.decode_lines(raw):
        if frame is None:
            out.append(line)
            continue
        new_obj, stripped = raccoon_sse.strip_delta_keys(frame, _REASONING_KEYS)
        if stripped:
            changed = True
        out.append(("data: " + json.dumps(new_obj, ensure_ascii=False)).encode("utf-8"))
    if not changed:
        return raw
    return b"\n".join(out)


_DONE_FRAME = b"data: [DONE]\n\n"


def _is_done_frame(frame):
    """是否是上游流的终止帧 `data: [DONE]`（要扣住，不能提前下发）。"""
    if isinstance(frame, raccoon_sse.Frame):
        return frame.kind == raccoon_sse.KIND_DONE
    try:
        return bytes(frame).strip() == b"data: [DONE]"
    except Exception:  # noqa: BLE001
        return False


def _observe_frames(stream, box, guard):
    """旁路扫描原始 OpenAI 帧：统计正文/finish/usage 并喂 loop guard，帧本身原样透出。

    Anthropic 面的翻译层只产出事件，判定「正文空 + finish=length」和复读守卫都得
    看原始帧，所以在进翻译层之前套一层旁路。
    """
    for frame in stream:
        content, reasoning, fin, usage = scan_frame(frame)
        if usage:
            box["usage"].update(usage)
        if fin:
            box["finish"] = fin
        if content:
            box["saw_content"] = True
        if guard is not None and (content or reasoning):
            if guard.feed(content) or guard.feed(reasoning):
                raise rc.RaccoonServerError(
                    "上游输出出现复读，已中止（loop guard）", status=502)
        yield frame


def _suppressed_frames(stream):
    """抬额度重试流：丢掉 reasoning（客户端已经看过第一轮思考）。"""
    for frame in stream:
        yield suppress_reasoning_frame(frame)


# ---------------------------------------------------------------------------
# 流式会话公共骨架（OpenAI chat 面 / Anthropic messages 面共用）
# ---------------------------------------------------------------------------

class StreamSession(object):
    """一次下游 SSE 会话的公共骨架：响应头 → 读帧 → guard → 写下游 → 释放。

    OpenAI chat 面把上游帧原样（扣住 [DONE]）写下游；Anthropic messages 面还要经
    ``ra.translate_stream`` 把同一批帧翻译成 ``content_block_*`` 事件。两者的帧语义
    与抬额度重试差别很大，但公共生命周期完全一致，收敛在这里：

    * ``start()`` —— 200 + text/event-stream 响应头（两个面逐字节相同）；
    * ``consume()`` —— 读完一次上游流；空闲超时时按既有策略重开（尚未下发内容时
      第 1 次同账号、第 2 次换号，已重试 2 次则抛 ``RaccoonTimeout``）；
    * ``serve()`` —— 外层 try/except/finally：客户端断开、``RaccoonError`` 映射、
      ``_leave_chat()`` 释放名额与 usage 落账。

    帧翻译、loop guard 的反馈与「思考吃光额度」抬额度重试仍由两个面各自的回调实现。
    """

    def __init__(self, handler, kind, stream, account, model, ctx):
        self.handler = handler
        self.kind = kind
        self.stream = stream
        self.account = account
        self.model = model
        self.ctx = ctx
        self.cfg = ctx["cfg"]
        self.guard = new_guard(self.cfg)
        self.attempts = 0
        self.auto_retry = bool(getattr(stream, "auto_retry", False))
        self.status = 200
        self.error = ""
        self.escalated = False

    def start(self):
        """写 SSE 响应头（两个面完全相同）。"""
        h = self.handler
        h.send_response(200)
        h.send_header("Content-Type", "text/event-stream; charset=utf-8")
        h.send_header("Cache-Control", "no-cache")
        h.send_header("Connection", "close")
        h.send_header("X-Accel-Buffering", "no")
        for key, val in h._cors_headers().items():
            h.send_header(key, val)
        h.end_headers()
        h._headers_sent = True
        h.close_connection = True

    def write(self, frame):
        self.handler._write_frame(frame)

    def consume(self, produce, has_output, timeout_message, on_reopen=None):
        """读完一次上游流；空闲超时且尚未下发内容时按既有策略重开。

        ``produce(session)`` 在 ``with session.stream`` 里读帧并写下游；
        ``has_output()`` 表示已经给客户端吐过内容（不能再重开）；
        ``on_reopen()`` 让协议面清掉自己跨尝试的状态（guard 由这里统一重置）。
        """
        while True:
            try:
                with self.stream:
                    produce(self)
                return
            except (socket.timeout, TimeoutError) as exc:
                if has_output() or self.attempts >= 2:
                    raise rc.RaccoonTimeout(
                        "%s（已重试 %d 次）：%s" % (timeout_message, self.attempts, exc),
                        account_uid=getattr(self.account, "uid", None))
                self.attempts += 1
                self.auto_retry = True
                self.stream, self.account, self.model = self.handler._reopen_chat(
                    self.ctx, self.account, self.attempts)
                self.guard = new_guard(self.cfg)
                if on_reopen is not None:
                    on_reopen()

    def serve(self, body, usage):
        """跑协议面的 body 并统一收尾（错误帧、_leave_chat、usage 落账）。

        ``usage`` 为 dict 或返回 dict 的可调用对象（Anthropic 面重开会替换容器）。
        """
        try:
            body(self)
        except (_ClientGone, BrokenPipeError, ConnectionResetError):
            self.error = "client disconnected"
        except rc.RaccoonError as exc:
            self.status = getattr(exc, "status", 502) or 502
            self.error = str(exc)[:200]
            if self.kind == "chat":
                self.handler._write_stream_error(exc)
            else:
                self.handler._write_messages_error(exc)
        finally:
            _leave_chat()
            record_usage({
                "ts": int(self.ctx["started"]), "kind": self.kind,
                "model": self.model, "account": getattr(self.account, "uid", ""),
                "stream": True, "status": self.status, "error": self.error,
                "escalated": self.escalated, "auto_retry": self.auto_retry,
                "usage": usage() if callable(usage) else usage,
                "elapsed_ms": int((time.time() - self.ctx["started"]) * 1000),
            })


def _allow_insecure():
    """逃生开关：`RACCOON_ALLOW_INSECURE=1` 时退回旧的宽松行为（仅供排障）。"""
    return str(os.environ.get("RACCOON_ALLOW_INSECURE", "")).strip().lower() in (
        "1", "true", "yes", "on")


def _issue_claim_ticket(uid, ttl=None):
    """签发一次性领取票据（内存态、短 TTL、单次消费）；返回 (ticket, ttl)。"""
    ttl = CLAIM_TICKET_TTL if ttl is None else float(ttl)
    now = time.time()
    ticket = secrets.token_urlsafe(24)
    with _CLAIM_TICKETS_LOCK:
        for key in [k for k, v in _CLAIM_TICKETS.items() if float(v.get("exp") or 0) <= now]:
            _CLAIM_TICKETS.pop(key, None)
        while len(_CLAIM_TICKETS) >= _CLAIM_TICKETS_MAX:
            _CLAIM_TICKETS.pop(next(iter(_CLAIM_TICKETS)), None)
        _CLAIM_TICKETS[ticket] = {"uid": str(uid), "exp": now + ttl}
    return ticket, ttl


def _consume_claim_ticket(ticket):
    """取出并作废票据；过期/不存在返回空串。"""
    with _CLAIM_TICKETS_LOCK:
        rec = _CLAIM_TICKETS.pop(str(ticket or ""), None)
    if not rec or float(rec.get("exp") or 0) <= time.time():
        return ""
    return str(rec.get("uid") or "")


def _merge_masked_slots(submitted):
    """面板回填的脱敏代理地址不得覆盖落盘明文。

    `/admin/state` 只回 `scheme://user:***@host:port`；面板没改就原样提交回来，
    这时按槽位 id 沿用已存的明文地址。只有用户重新输入了完整地址才替换；
    改了地址却仍留着脱敏口令的，直接报错而不是静默丢掉用户的修改。
    """
    marker = ":%s@" % raccoon_settings.PROXY_MASK
    stored = {}
    for slot in raccoon_settings.proxy_slots(DATA_DIR):
        stored[str(slot.get("id") or "")] = slot
    out = []
    for raw in submitted:
        if not isinstance(raw, dict):
            out.append(raw)
            continue
        entry = dict(raw)
        url = str(entry.get("url") or "")
        if marker in url:
            slot_id = str(entry.get("id") or "").strip()
            current = stored.get(slot_id)
            if current is None:
                raise ValueError("代理槽地址仍是脱敏形态，请重新输入完整代理地址")
            if url != raccoon_settings.mask_proxy_url(current["url"]):
                raise ValueError("代理槽 %s 的地址被改动但口令仍是脱敏形态，"
                                 "请重新输入完整代理地址" % (slot_id or "?"))
            entry["url"] = current["url"]
        out.append(entry)
    return out


# ---------------------------------------------------------------------------
# HTTP Handler
# ---------------------------------------------------------------------------

class BodyTooLarge(Exception):
    def __init__(self, length, limit=None):
        super().__init__("payload too large")
        self.length = length
        self.limit = limit


class _ClientGone(Exception):
    """写下游失败（客户端断开 / 慢客户端写超时）。

    必须和「上游读超时」分开：写失败后再重开上游只会白扣额度，必须直接收尾。
    """


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "raccoon2api-hub/" + VERSION
    protocol_version = "HTTP/1.1"
    # StreamRequestHandler.setup() 会据此 settimeout：读请求行/请求体、写响应都受限，
    # 慢客户端不会永久占住 handler 线程（写超时由 _write_frame 转成 _ClientGone）。
    timeout = CLIENT_SOCKET_TIMEOUT
    _headers_sent = False

    # ---- 基础工具 ---------------------------------------------------------

    def log_message(self, fmt, *args):  # 静音默认访问日志
        if os.environ.get("RACCOON_ACCESS_LOG", "").strip().lower() in ("1", "true", "yes", "on"):
            log("http %s" % (fmt % args))

    def _send(self, status, body=b"", content_type="application/json; charset=utf-8",
              extra_headers=None):
        if getattr(self, "_headers_sent", False):
            # SSE 头已发出：再写一次 HTTP 响应会把状态行插进 SSE 正文中间
            return
        if isinstance(body, str):
            body = body.encode("utf-8")
        headers = dict(extra_headers or {})
        lowered = {str(k).lower() for k in headers}
        path = str(getattr(self, "path", "") or "").split("?", 1)[0]
        if path.startswith("/admin/") and "cache-control" not in lowered:
            # 管理面 JSON 含账号/配置/用量：禁止浏览器与中间层缓存
            headers["Cache-Control"] = "no-store"
            lowered.add("cache-control")
        if (content_type.startswith("application/json")
                and "x-content-type-options" not in lowered):
            headers["X-Content-Type-Options"] = "nosniff"
            lowered.add("x-content-type-options")
        if "connection" not in lowered and getattr(self, "close_connection", False):
            # 连接会被关闭（未读 body / 未鉴权路径）：明确告知客户端不要复用
            headers["Connection"] = "close"
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, val in headers.items():
            self.send_header(key, val)
        self.end_headers()
        if body:
            try:
                self.wfile.write(body)
            except OSError:
                pass

    def _write_frame(self, data):
        """往 SSE 流写一帧；任何写失败都转成 _ClientGone（不重试上游）。"""
        try:
            self.wfile.write(data)
            self.wfile.flush()
        except (OSError, ValueError) as exc:
            raise _ClientGone(str(exc) or type(exc).__name__)

    def _json(self, status, obj, extra_headers=None):
        self._send(status, json.dumps(obj, ensure_ascii=False),
                   extra_headers=extra_headers)

    @staticmethod
    def _error_payload(message, err_type="invalid_request_error", code=None):
        payload = {"error": {"message": str(message), "type": err_type}}
        if code:
            payload["error"]["code"] = code
        return payload

    def _error(self, status, message, err_type="invalid_request_error",
               code=None, extra_headers=None):
        if getattr(self, "_headers_sent", False):
            return
        payload = self._error_payload(message, err_type, code)
        self._json(status, payload, extra_headers=extra_headers)

    def _reject_unread(self, status, message, err_type="invalid_request_error",
                       code=None):
        """请求体没读就提前返回：必须关连接，避免 keep-alive 残留字节污染下一请求。

        HTTP/1.1 下没消费 Content-Length 指定字节就回 401/404，同一连接的下一个请求
        会把残留 body 当成请求行解析（400/501 串包），所以统一走这里。
        """
        self.close_connection = True
        return self._error(status, message, err_type, code=code,
                           extra_headers={"Connection": "close"})

    def _cors_headers(self):
        return {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": ("Authorization, Content-Type, X-Session-Id, "
                                             "X-Conversation-Id, X-API-Key, anthropic-version, "
                                             + _ADMIN_CSRF_HEADER),
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        }

    def _read_body(self, limit):
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            if "chunked" in str(self.headers.get("Transfer-Encoding") or "").lower():
                # body 没读：keep-alive 下残留字节会被当成下一个请求行
                self.close_connection = True
                raise ValueError("不支持 chunked 请求体，请带 Content-Length")
            return b""
        try:
            length = int(raw_len)
        except ValueError:
            self.close_connection = True
            raise ValueError("Content-Length 非法")
        if length < 0:
            self.close_connection = True
            raise ValueError("Content-Length 非法")
        if length > limit:
            self.close_connection = True
            raise BodyTooLarge(length, limit)
        data = bytearray()
        while len(data) < length:
            try:
                chunk = self.rfile.read(min(65536, length - len(data)))
            except (socket.timeout, TimeoutError):
                self.close_connection = True
                raise ValueError("读取请求体超时")
            if not chunk:
                break
            data += chunk
            if len(data) > limit:
                self.close_connection = True
                raise BodyTooLarge(len(data), limit)
        return bytes(data)

    def _read_json(self, limit=MAX_PAYLOAD_BYTES):
        raw = self._read_body(limit)
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            raise ValueError("invalid JSON body")

    # ---- 鉴权 -------------------------------------------------------------

    def _api_key_ok(self):
        if not API_KEY:
            return True
        auth = str(self.headers.get("Authorization") or "").strip()
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        if not token:
            token = str(self.headers.get("X-API-Key") or "").strip()
        return rc._const_eq(token, API_KEY)

    def _is_loopback(self):
        host = str(self.client_address[0] or "")
        return host in ("127.0.0.1", "::1", "localhost") or host.startswith("127.")

    def _has_forwarded_headers(self):
        """请求是否经过反代：带任一代理转发头就不能再当「本机直连」信任。

        线上 Caddy → 127.0.0.1:8792，网关看到的 client_address 永远是 127.0.0.1，
        只看环回等于把公网请求当本机放行（同 doubao internal/server/handler.go:260-264）。
        """
        return any(name in self.headers for name in _PROXY_FORWARD_HEADERS)

    def _is_trusted_loopback(self):
        """环回直连且没经过反代；逃生开关打开时退回旧行为。"""
        if _allow_insecure():
            return self._is_loopback()
        return self._is_loopback() and not self._has_forwarded_headers()

    def _admin_write_guard(self):
        """管理面写操作（POST）的 CSRF 防护；返回 (status, message) 或 None。

        浏览器里的跨站表单（`enctype="text/plain"`）能直接 POST 到
        `http://127.0.0.1:8788/admin/...` 却带不上自定义头，所以要求
        `Content-Type: application/json` + `X-Raccoon-Admin` 头。
        """
        if _allow_insecure():
            return None
        ctype = str(self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            return 415, "管理面写操作只接受 Content-Type: application/json"
        if not str(self.headers.get(_ADMIN_CSRF_HEADER) or "").strip():
            return 403, "缺少 %s 请求头（防跨站表单）" % _ADMIN_CSRF_HEADER
        return None

    def _admin_ok(self):
        """管理面：面板会话 cookie / Bearer 管理口令 / 未设口令时的环回。"""
        if _session_valid(_cookie_value(self.headers, "rc_session")):
            return True
        auth = str(self.headers.get("Authorization") or "").strip()
        if ADMIN_PASSWORD and auth.lower().startswith("bearer "):
            if rc._const_eq(auth[7:].strip(), ADMIN_PASSWORD):
                return True
        if not ADMIN_PASSWORD and self._is_trusted_loopback():
            return True
        return False

    # ---- 路由 -------------------------------------------------------------

    def do_OPTIONS(self):
        self._headers_sent = False
        self.close_connection = True
        self._send(204, b"", extra_headers=self._cors_headers())

    def do_GET(self):
        self._headers_sent = False
        path, _, query = self.path.partition("?")
        path = path.rstrip("/") or "/"
        params = urllib.parse.parse_qs(query)
        try:
            if path in ("/", "/panel", "/panel.html"):
                return self._serve_panel()
            if path == "/health":
                # 未鉴权路径：短连接（不强求 keep-alive），用完即关避免空闲线程被长期占住
                self.close_connection = True
                return self._json(200, {"ok": True, "version": VERSION,
                                        "data_dir": DATA_DIR})
            if path == "/auth/callback":
                return self._oauth_callback_get(params)
            if path == "/claim/stay.user.js":
                self.close_connection = True
                body = raccoon_stay.render(self._public_origin()).encode("utf-8")
                return self._send(200, body, "application/javascript; charset=utf-8",
                                  {"Cache-Control": "no-store",
                                   "X-Content-Type-Options": "nosniff"})
            if path.startswith("/claim/bm/"):
                return self._claim_ticket_exchange(path[len("/claim/bm/"):])
            if path in ("/v1/models", "/models"):
                if not self._api_key_ok():
                    return self._reject_unread(401, "invalid api key", "authentication_error")
                return self._get_models()
            if path.startswith("/admin/"):
                if not self._admin_ok():
                    return self._reject_unread(401, "需要面板会话或管理口令",
                                               "authentication_error")
                return self._admin_get(path, params)
            return self._reject_unread(404, "not found: %s" % path)
        except rc.RaccoonError as exc:
            return self._raccoon_error(exc)
        except Exception as exc:  # noqa: BLE001 - 网关不能因单请求异常崩掉
            log("GET %s 异常：%r" % (path, exc))
            return self._reject_unread(500, "internal error: %s" % exc, "server_error")

    def do_POST(self):
        self._headers_sent = False
        path, _, _query = self.path.partition("?")
        path = path.rstrip("/") or "/"
        try:
            if path.startswith("/admin/"):
                guard = self._admin_write_guard()
                if guard is not None:
                    # body 没读，直接关连接，避免 keep-alive 把残留 body 当成下一个请求行
                    return self._reject_unread(guard[0], guard[1])
            if path == "/admin/login":
                return self._admin_login()
            if path == "/admin/logout":
                return self._admin_logout()
            if path.startswith("/admin/"):
                if not self._admin_ok():
                    return self._reject_unread(401, "需要面板会话或管理口令",
                                               "authentication_error")
                return self._admin_post(path)
            if path in ("/v1/chat/completions", "/chat/completions"):
                if not self._api_key_ok():
                    return self._reject_unread(401, "invalid api key", "authentication_error")
                return self._post_chat()
            if path in ("/v1/messages", "/messages"):
                if not self._api_key_ok():
                    return self._reject_unread(401, "invalid api key", "authentication_error")
                return self._post_messages()
            if path in ("/v1/messages/count_tokens", "/messages/count_tokens"):
                if not self._api_key_ok():
                    return self._reject_unread(401, "invalid api key", "authentication_error")
                try:
                    payload = self._read_json()
                except ValueError as exc:
                    return self._error(400, str(exc))
                return self._json(200, ra.count_tokens(payload), self._cors_headers())
            if path in ("/v1/images/generations", "/images/generations",
                        "/v1/images/edits", "/images/edits"):
                if not self._api_key_ok():
                    return self._reject_unread(401, "invalid api key", "authentication_error")
                return self._post_image(path)
            return self._reject_unread(404, "not found: %s" % path)
        except BodyTooLarge as exc:
            self.close_connection = True
            limit = getattr(exc, "limit", None) or MAX_PAYLOAD_BYTES
            return self._error(413, "payload too large (%d bytes > %d limit)"
                               % (exc.length, limit))
        except ValueError as exc:
            return self._error(400, str(exc))
        except rc.RaccoonError as exc:
            return self._raccoon_error(exc)
        except Exception as exc:  # noqa: BLE001
            log("POST %s 异常：%r" % (path, exc))
            return self._error(500, "internal error: %s" % exc, "server_error")

    # ---- 错误映射 ---------------------------------------------------------

    def _raccoon_error(self, exc):
        if isinstance(exc, rc.RaccoonBadRequest):
            status, err_type = 400, "invalid_request_error"
        elif isinstance(exc, rc.RaccoonRejected):
            # 内容/策略拒答：账号无辜，透传 403，别让客户端当成网关故障重试
            status, err_type = 403, "invalid_request_error"
        elif isinstance(exc, rc.RaccoonTimeout):
            status, err_type = 504, "server_error"
        elif isinstance(exc, rc.RaccoonRestricted):
            # 账号级风控：换模型无效、窗口内重试只会加深标记，不透传 Retry-After
            status, err_type = 429, "rate_limit_error"
        elif isinstance(exc, rc.RaccoonAuthError):
            status, err_type = 502, "server_error"
        elif isinstance(exc, (rc.RaccoonNotFound, rc.RaccoonConflict)):
            status, err_type = 409, "invalid_request_error"
        elif isinstance(exc, rc.RaccoonBusy):
            status, err_type = 429, "rate_limit_error"
        elif getattr(exc, "status", None) == 429:
            status, err_type = 429, "rate_limit_error"
        elif getattr(exc, "status", None) in (400, 422):
            status, err_type = 400, "invalid_request_error"
        else:
            status, err_type = 502, "server_error"
        return self._error(status, str(exc), err_type,
                           code=getattr(exc, "code", None))

    # ---- 面板 -------------------------------------------------------------

    def _serve_panel(self):
        self.close_connection = True
        try:
            with open(PANEL_PATH, "rb") as fh:
                body = fh.read()
        except OSError:
            return self._send(404, "panel.html 未找到", "text/plain; charset=utf-8")
        self._send(200, body, "text/html; charset=utf-8",
                   {"Cache-Control": "no-store",
                    "X-Frame-Options": "DENY",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                    "Content-Security-Policy": "frame-ancestors 'none'; base-uri 'none'"})

    def _login_client_ip(self):
        """登录限流桶的客户端 IP：反代（Caddy）会把对端 IP 追加在 XFF 末段。"""
        xff = str(self.headers.get("X-Forwarded-For") or "")
        if xff:
            parts = [part.strip() for part in xff.split(",") if part.strip()]
            if parts:
                return parts[-1][:64]
        return str(self.client_address[0] if self.client_address else "-")[:64]

    def _admin_login(self):
        try:
            payload = self._read_json(64 * 1024)
        except ValueError:
            payload = {}
        password = str((payload or {}).get("password") or "")
        if not ADMIN_PASSWORD:
            if self._is_trusted_loopback():
                return self._json(200, {"ok": True, "message": "未设置管理口令，环回免登录"})
            return self._error(403, "未设置管理口令，仅允许本机访问；请设置 RACCOON_ADMIN_PASSWORD")
        ip = self._login_client_ip()
        retry_after = _login_fail_retry_after(ip)
        if retry_after:
            return self._error(429, "登录失败次数过多，请 %d 秒后再试" % retry_after,
                               "rate_limit_error",
                               extra_headers={"Retry-After": str(retry_after)})
        if not rc._const_eq(password, ADMIN_PASSWORD):
            _record_login_failure(ip)
            return self._error(401, "口令错误", "authentication_error")
        _clear_login_failures(ip)
        cookie = "rc_session=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d%s" % (
            _session_token(), _SESSION_TTL,
            "; Secure" if self._request_is_https() else "")
        return self._json(200, {"ok": True}, {"Set-Cookie": cookie})

    def _request_is_https(self):
        """请求是否经 TLS 终止的反代进来（决定会话 cookie 要不要带 Secure）。

        本地 HTTP 调试不能带 Secure（否则浏览器不会回传 cookie），所以只在
        `X-Forwarded-Proto: https` / `X-Forwarded-Ssl: on` / 自身就是 TLS 连接时加。
        """
        proto = str(self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        if proto:
            return proto == "https"
        if str(self.headers.get("X-Forwarded-Ssl") or "").strip().lower() == "on":
            return True
        return hasattr(self.connection, "getpeercert")

    def _admin_logout(self):
        # 面板实际会发 `{}`：小 body 读掉再回，读不了（超限/超时）已置 close_connection
        try:
            self._read_body(4096)
        except (ValueError, BodyTooLarge):
            pass
        cookie = "rc_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
        return self._json(200, {"ok": True}, {"Set-Cookie": cookie})

    # ---- 模型 -------------------------------------------------------------

    def _get_models(self):
        cfg = rc.load_config(DATA_DIR)
        if not rc.configured_config(cfg):
            return self._error(503, "小浣熊出口未启用：请在面板打开「启用」。")
        try:
            data = rc.model_entries(cfg)
        except rc.RaccoonAuthError as exc:
            return self._error(502, str(exc), "server_error")
        if cfg.get("images_enabled", True):
            now = int(time.time())
            known = {str(item.get("id")) for item in data}
            for alias in rc.IMAGE_ALIASES:
                if alias in known:
                    continue
                data.append({
                    "id": alias, "object": "model", "created": now,
                    "owned_by": "raccoon", "provider": "raccoon",
                    "name": "%s（小浣熊生图别名）" % alias,
                    "capabilities": {"vision": False, "tool_calls": False,
                                     "reasoning": False},
                    "category": "image", "alias_of": rc.IMAGE_MODEL_ID,
                })
        return self._json(200, {"object": "list", "data": data,
                                "catalog": rc.models_meta(cfg)},
                          self._cors_headers())

    # ---- 对话 -------------------------------------------------------------

    def _open_chat(self, payload, kind, translate=None):
        """OpenAI `/v1/chat/completions` 与 Anthropic `/v1/messages` 的公共初始化。

        payload 已解析成 dict；translate 为 Anthropic 翻译（None 表示 OpenAI 原生）。
        成功返回 (want_stream, stream, account, model, ctx)；失败路径已写响应并返回 None。
        """
        cfg = rc.load_config(DATA_DIR)
        if not rc.configured_config(cfg):
            self._error(503, "小浣熊出口未启用：请在面板打开「启用」。")
            return None
        try:
            chat_payload = translate(payload) if translate is not None else dict(payload)
        except ValueError as exc:
            self._error(400, str(exc))
            return None
        model, model_err = resolve_model(chat_payload.get("model"), cfg)
        if model_err:
            self._error(400, model_err, code="model_not_found")
            return None
        chat_payload["model"] = model
        want_stream = bool(chat_payload.get("stream"))
        started = time.time()
        if not _enter_chat():
            self._error(503, "并发已满，请稍后重试", "server_error")
            return None
        session_key = session_key_for(chat_payload, self.headers)
        try:
            body, turn_title = rc.build_chat_body(chat_payload, cfg)
            if not want_stream:
                # 非流式客户端改走同源 /llm/v1 的非流式（见 rc._chat_url）
                body["stream"] = False
            stream, account, served_model = rc.open_chat(
                cfg, body, session_key, turn_title=turn_title,
                deadline=started + CHAT_DEADLINE_SECONDS)
            stream = guard_stream(stream, body, cfg)
        except rc.RaccoonError as exc:
            _leave_chat()
            record_usage({"ts": int(started), "kind": kind, "model": model,
                          "status": getattr(exc, "status", 502) or 502,
                          "elapsed_ms": int((time.time() - started) * 1000),
                          "error": str(exc)[:200]})
            self._raccoon_error(exc)
            return None
        except Exception:
            _leave_chat()
            raise
        ctx = {"cfg": cfg, "body": body, "payload": chat_payload,
               "session_key": session_key, "turn_title": turn_title,
               "started": started, "deadline": started + CHAT_DEADLINE_SECONDS}
        return want_stream, stream, account, served_model, ctx

    def _post_chat(self):
        payload = self._read_json()
        if not isinstance(payload, dict):
            return self._error(400, "请求体必须是 JSON 对象")
        opened = self._open_chat(payload, "chat")
        if opened is None:
            return None
        want_stream, stream, account, model, ctx = opened
        if want_stream:
            return self._chat_stream(stream, account, model, ctx)
        return self._chat_nonstream(stream, account, model, ctx)

    def _write_stream_error(self, exc):
        try:
            self.wfile.write(("data: " + json.dumps(
                {"error": {"message": str(exc), "type": "server_error"}},
                ensure_ascii=False) + "\n\n").encode("utf-8"))
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()
        except Exception:  # noqa: BLE001
            pass

    def _chat_stream(self, stream, account, model, ctx):
        session = StreamSession(self, "chat", stream, account, model, ctx)
        session.start()
        state = {
            "box": {"saw_content": False, "finish": "", "usage": {}},
            "held_done": None,
        }

        def body(sess):
            def produce(s):
                # 读帧 → 旁路统计 + loop guard（_observe_frames）→（扣住 [DONE] 后）写下游
                for frame in _observe_frames(s.stream, state["box"], s.guard):
                    if frame.startswith(b":"):
                        # 保活注释帧（_HeartbeatRaw 补的），原样转发给下游
                        s.write(frame)
                        continue
                    if _is_done_frame(frame):
                        # 终止帧先扣住：正文空 + finish=length 时还要抬额度重试，
                        # [DONE] 一旦下发，认它的客户端就收尾，重试内容全丢
                        state["held_done"] = frame
                        continue
                    s.write(frame)

            sess.consume(produce, lambda: state["box"]["saw_content"], "上游正文超时")
            terminated = False
            if (not state["box"]["saw_content"] and state["box"]["finish"] == "length"
                    and not sess.escalated
                    and sess.cfg.get("reasoning_escalation", True)):
                # 思考吃光额度：正文空 + finish=length，抬额度重试一次
                sess.escalated = True
                state["held_done"] = None  # 第一段终止帧作废，重试流结束后统一收尾
                terminated = self._retry_stream(ctx, sess.model, sess.guard)
            if not terminated:
                # 只有一次终止帧，且一定在重试内容之后
                self._write_frame(state["held_done"] or _DONE_FRAME)

        session.serve(body, lambda: state["box"]["usage"])

    def _reopen_chat(self, ctx, account, attempt):
        """正文超时重开：第 1 次同账号同模型，第 2 次换账号同模型。"""
        cfg = ctx["cfg"]
        uid = getattr(account, "uid", "")
        deadline = ctx.get("deadline")
        if attempt == 1 and uid:
            try:
                stream, acct, model = rc.open_chat(
                    cfg, ctx["body"], ctx["session_key"],
                    allowed_accounts=[uid], turn_title=ctx["turn_title"],
                    deadline=deadline)
                return guard_stream(stream, ctx["body"], cfg), acct, model
            except rc.RaccoonError:
                pass
        stream, acct, model = rc.open_chat(
            cfg, ctx["body"], ctx["session_key"],
            exclude_accounts=[uid] if uid else None,
            turn_title=ctx["turn_title"], deadline=deadline)
        return guard_stream(stream, ctx["body"], cfg), acct, model

    def _retry_stream(self, ctx, model, guard):
        """抬额度重试：丢弃重试流里的 reasoning（客户端已经看过第一轮思考）。

        返回 True 表示已经自己写过终止帧（错误路径），调用方不要再补 [DONE]。
        """
        cfg = ctx["cfg"]
        try:
            stream2, _acct2, _model2 = rc.open_chat(
                cfg, escalated_body(ctx["body"]), ctx["session_key"],
                turn_title=ctx["turn_title"], deadline=ctx.get("deadline"))
            stream2 = guard_stream(stream2, ctx["body"], cfg)
        except rc.RaccoonError as exc:
            self._write_stream_error(exc)
            return True
        saw_content = False
        finish = ""
        try:
            with stream2:
                for frame in stream2:
                    if _is_done_frame(frame):
                        continue  # 终止帧由调用方统一收尾
                    frame = suppress_reasoning_frame(frame)
                    content, _reasoning, fin, _usage = scan_frame(frame)
                    if fin:
                        finish = fin
                    if content:
                        saw_content = True
                        if guard is not None and guard.feed(content):
                            raise rc.RaccoonServerError(
                                "上游输出出现复读，已中止（loop guard）", status=502)
                    self._write_frame(frame)
        except (socket.timeout, TimeoutError) as exc:
            # 抬额度重试流的读超时：统一成 RaccoonTimeout 交给调用方收尾
            raise rc.RaccoonTimeout("上游正文超时（抬额度重试）：%s" % exc)
        except rc.RaccoonError as exc:
            self._write_stream_error(exc)
            return True
        if not saw_content and finish == "length":
            self._write_stream_error(rc.RaccoonServerError(
                "思考吃光了输出额度（max_tokens 已抬到 %d 仍无正文），请换非思考模型或调大 max_tokens"
                % int(rc.ESCALATED_MAX_TOKENS), status=502))
            return True
        return False

    def _run_nonstream(self, stream, account, model, ctx):
        """非流式公共主体（OpenAI chat / Anthropic messages 共用）。

        loop guard → 正文超时重开（最多 2 次）→ 思考吃光额度抬额度重试一次 → usage 兜底。
        返回 (result, account, model, escalated, auto_retry)；调用方负责名额与落账。
        """
        cfg = ctx["cfg"]
        guard = new_guard(cfg)
        escalated = False
        auto_retry = bool(getattr(stream, "auto_retry", False))
        attempts = 0
        budget = float(cfg.get("body_timeout_seconds") or 0.0)
        while True:
            try:
                deadline = (time.time() + budget) if budget > 0.0 else None
                with stream:
                    result = aggregate_stream(stream, model, deadline=deadline)
                break
            except (socket.timeout, TimeoutError) as exc:
                if attempts >= 2:
                    raise rc.RaccoonTimeout(
                        "上游正文超时（已重试 %d 次）：%s" % (attempts, exc),
                        account_uid=getattr(account, "uid", None))
                attempts += 1
                auto_retry = True
                stream, account, model = self._reopen_chat(ctx, account, attempts)
                guard = new_guard(cfg)
        choice = result["choices"][0]
        message = choice.get("message") or {}
        text = message.get("content") or ""
        reasoning = message.get("reasoning_content") or ""
        finish = choice.get("finish_reason")
        if guard is not None and (guard.feed(text) or guard.feed(reasoning)):
            raise rc.RaccoonServerError("上游输出出现复读，已中止（loop guard）", status=502)
        exhausted = (not text and not message.get("tool_calls") and finish == "length")
        if exhausted and cfg.get("reasoning_escalation", True):
            escalated = True
            stream2, account, _model2 = rc.open_chat(
                cfg, escalated_body(ctx["body"]), ctx["session_key"],
                turn_title=ctx["turn_title"], deadline=ctx.get("deadline"))
            stream2 = guard_stream(stream2, ctx["body"], cfg)
            with stream2:
                result = aggregate_stream(stream2, model)
            choice = result["choices"][0]
            message = choice.get("message") or {}
            text = message.get("content") or ""
            reasoning = message.get("reasoning_content") or ""
            if not text and not message.get("tool_calls") \
                    and choice.get("finish_reason") == "length":
                raise rc.RaccoonServerError(
                    "思考吃光了输出额度（max_tokens 已抬到 %d 仍无正文），"
                    "请换非思考模型或调大 max_tokens" % int(rc.ESCALATED_MAX_TOKENS),
                    status=502)
        if not result.get("usage"):
            result["usage"] = estimate_usage(ctx["payload"], text, reasoning)
        return result, account, model, escalated, auto_retry

    def _chat_nonstream(self, stream, account, model, ctx):
        escalated = False
        auto_retry = bool(getattr(stream, "auto_retry", False))
        try:
            result, account, model, escalated, auto_retry = self._run_nonstream(
                stream, account, model, ctx)
        except rc.RaccoonError as exc:
            record_usage({"ts": int(ctx["started"]), "kind": "chat", "model": model,
                          "account": getattr(account, "uid", ""), "stream": False,
                          "status": getattr(exc, "status", 502) or 502,
                          "error": str(exc)[:200],
                          "escalated": escalated, "auto_retry": auto_retry,
                          "elapsed_ms": int((time.time() - ctx["started"]) * 1000)})
            return self._raccoon_error(exc)
        finally:
            _leave_chat()
        record_usage({"ts": int(ctx["started"]), "kind": "chat", "model": model,
                      "account": getattr(account, "uid", ""), "stream": False,
                      "status": 200, "escalated": escalated, "auto_retry": auto_retry,
                      "elapsed_ms": int((time.time() - ctx["started"]) * 1000),
                      "usage": result.get("usage") or {}})
        return self._json(200, result, self._cors_headers())

    # ---- Anthropic Messages ------------------------------------------------

    def _post_messages(self):
        payload = self._read_json()
        if not isinstance(payload, dict):
            return self._error(400, "请求体必须是 JSON 对象")
        opened = self._open_chat(
            payload, "messages",
            translate=lambda p: ra.to_chat_payload(p, default_model=rc.DEFAULT_MODEL))
        if opened is None:
            return None
        want_stream, stream, account, model, ctx = opened
        if want_stream:
            return self._messages_stream(stream, account, model, ctx)
        return self._messages_nonstream(stream, account, model, ctx)

    def _messages_stream(self, stream, account, model, ctx):
        session = StreamSession(self, "messages", stream, account, model, ctx)
        session.start()
        state = {
            "emitted": False,
            "box": {"saw_content": False, "finish": "", "usage": {}},
            "hold": {},
        }

        def reset():
            state["emitted"] = False
            state["box"] = {"saw_content": False, "finish": "", "usage": {}}
            state["hold"] = {}

        def body(sess):
            def produce(s):
                for event in ra.translate_stream(
                        _observe_frames(s.stream, state["box"], s.guard),
                        model=s.model, hold=state["hold"]):
                    # `:` 开头的保活注释帧由翻译层原样透传：深度思考静默时
                    # Anthropic 面不能零字节，否则中间层按空闲断连
                    s.write(event)
                    state["emitted"] = True

            sess.consume(produce, lambda: state["emitted"], "上游正文超时",
                         on_reopen=reset)
            box = state["box"]
            hold = state["hold"]
            if ("tail" in hold and not box["saw_content"] and box["finish"] == "length"
                    and not sess.escalated
                    and sess.cfg.get("reasoning_escalation", True)):
                # 思考吃光额度：终止帧还扣在 hold 里，先抬额度重试再收尾
                sess.escalated = True
                self._retry_messages(ctx, sess.model, sess.guard, hold)
            elif "tail" in hold:
                for event in hold["tail"]:
                    self._write_frame(event)

        session.serve(body, lambda: state["box"]["usage"])

    def _write_messages_error(self, exc):
        try:
            self.wfile.write((
                "event: error\ndata: " + json.dumps(
                    {"type": "error", "error": {"type": "api_error",
                                                "message": str(exc)}},
                    ensure_ascii=False) + "\n\n").encode("utf-8"))
            self.wfile.write(b"event: message_stop\ndata: "
                             b"{\"type\":\"message_stop\"}\n\n")
            self.wfile.flush()
        except Exception:  # noqa: BLE001
            pass

    def _retry_messages(self, ctx, model, guard, hold):
        """Anthropic 面抬额度重试：接在同一段消息后面（不重发 message_start）。

        第一段的 `message_delta` / `message_stop` 还扣在 `hold["tail"]` 里作废，
        重试流用自己的收尾；块序号从 `hold["next_index"]` 接着排。
        """
        cfg = ctx["cfg"]
        try:
            stream2, _acct2, _model2 = rc.open_chat(
                cfg, escalated_body(ctx["body"]), ctx["session_key"],
                turn_title=ctx["turn_title"], deadline=ctx.get("deadline"))
            stream2 = guard_stream(stream2, ctx["body"], cfg)
        except rc.RaccoonError as exc:
            self._write_messages_error(exc)
            return
        box = {"saw_content": False, "finish": "", "usage": {}}
        hold2 = {}
        try:
            with stream2:
                for event in ra.translate_stream(
                        _observe_frames(_suppressed_frames(stream2), box, guard),
                        model=model, hold=hold2,
                        continue_index=int(hold.get("next_index") or 0)):
                    self._write_frame(event)
        except (socket.timeout, TimeoutError) as exc:
            # 抬额度重试流的读超时：统一成 RaccoonTimeout 交给调用方收尾
            raise rc.RaccoonTimeout("上游正文超时（抬额度重试）：%s" % exc)
        except rc.RaccoonError as exc:
            self._write_messages_error(exc)
            return
        if not box["saw_content"] and box["finish"] == "length":
            # 重试仍为空：终止帧还扣在 hold2 里，直接作废，只发 error + 单个 message_stop
            self._write_messages_error(rc.RaccoonServerError(
                "思考吃光了输出额度（max_tokens 已抬到 %d 仍无正文），请换非思考模型或调大 max_tokens"
                % int(rc.ESCALATED_MAX_TOKENS), status=502))
            return
        for event in hold2.get("tail") or ():
            self._write_frame(event)

    def _messages_nonstream(self, stream, account, model, ctx):
        try:
            result, account, model, _escalated, _auto_retry = self._run_nonstream(
                stream, account, model, ctx)
            message_obj = ra.from_chat_response(result, model=model)
        except rc.RaccoonError as exc:
            record_usage({"ts": int(ctx["started"]), "kind": "messages",
                          "model": model, "account": getattr(account, "uid", ""),
                          "stream": False,
                          "status": getattr(exc, "status", 502) or 502,
                          "error": str(exc)[:200],
                          "elapsed_ms": int((time.time() - ctx["started"]) * 1000)})
            return self._raccoon_error(exc)
        finally:
            _leave_chat()
        record_usage({"ts": int(ctx["started"]), "kind": "messages", "model": model,
                      "account": getattr(account, "uid", ""), "stream": False,
                      "status": 200,
                      "elapsed_ms": int((time.time() - ctx["started"]) * 1000),
                      "usage": result.get("usage") or {}})
        return self._json(200, message_obj, self._cors_headers())

    # ---- 生图 / 改图 ------------------------------------------------------

    def _post_image(self, path):
        cfg = rc.load_config(DATA_DIR)
        if not rc.configured_config(cfg):
            return self._error(503, "小浣熊出口未启用：请在面板打开「启用」。")
        is_edit = path in ("/v1/images/edits", "/images/edits")
        content_type = str(self.headers.get("Content-Type") or "")
        limit = max(MAX_PAYLOAD_BYTES, IMAGE_PAYLOAD_BYTES)
        if is_edit and "multipart/form-data" in content_type.lower():
            payload = raccoon_media.parse_edit_multipart(self._read_body(limit),
                                                         content_type)
        else:
            payload = self._read_json(limit)
            if not isinstance(payload, dict):
                return self._error(400, "请求体必须是 JSON 对象")
        model_name = str(payload.get("model") or rc.IMAGE_MODEL_ID).strip()
        if model_name and model_name not in (rc.IMAGE_MODEL_ID,) + tuple(rc.IMAGE_ALIASES):
            return self._error(400, "未知生图模型：%s（可用：%s）"
                               % (model_name, ", ".join((rc.IMAGE_MODEL_ID,)
                                                        + tuple(rc.IMAGE_ALIASES))))
        started = time.time()
        try:
            if is_edit:
                res, account = rc.edit_image(cfg, payload)
            else:
                res, account = rc.generate_image(cfg, payload)
        except rc.RaccoonBadRequest as exc:
            record_usage({"ts": int(started), "kind": "image", "model": model_name,
                          "status": 400, "error": str(exc)[:200],
                          "elapsed_ms": int((time.time() - started) * 1000)})
            return self._error(400, str(exc))
        except rc.RaccoonError as exc:
            status = 429 if getattr(exc, "status", None) == 429 else 502
            record_usage({"ts": int(started), "kind": "image", "model": model_name,
                          "status": status, "error": str(exc)[:200],
                          "elapsed_ms": int((time.time() - started) * 1000)})
            return self._error(status, str(exc),
                               "rate_limit_error" if status == 429 else "server_error")
        usage = res.get("usage") if isinstance(res.get("usage"), dict) else {}
        record_usage({"ts": int(started), "kind": "image", "model": model_name,
                      "account": getattr(account, "uid", ""), "status": 200,
                      "elapsed_ms": int((time.time() - started) * 1000),
                      "usage": usage})
        return self._json(200, res, self._cors_headers())

    # ---- OAuth 环回 -------------------------------------------------------

    def _oauth_callback_get(self, params):
        self.close_connection = True
        cfg = rc.load_config(DATA_DIR)
        status, html = rc.oauth_callback_get(cfg, params)
        self._send(status, html, "text/html; charset=utf-8",
                   {"Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                    "Content-Security-Policy":
                        "default-src 'none'; script-src 'unsafe-inline'; "
                        "frame-ancestors 'none'"})

    # ---- 管理面 GET -------------------------------------------------------

    def _admin_get(self, path, params):
        cfg = rc.load_config(DATA_DIR)
        if path == "/admin/state":
            out = {
                "version": VERSION,
                "data_dir": DATA_DIR,
                "api_key_set": bool(API_KEY),
                "admin_password_set": bool(ADMIN_PASSWORD),
                "raccoon": rc.masked_config(DATA_DIR),
                "proxy_slots": [
                    dict(slot, url=raccoon_settings.mask_proxy_url(slot.get("url")))
                    for slot in raccoon_settings.proxy_slots(DATA_DIR)],
                "model_reasoning_efforts": raccoon_settings.model_reasoning_efforts(DATA_DIR),
                "checkin_delay": list(raccoon_settings.checkin_delay_range(DATA_DIR)),
                "scheduler": (SCHEDULER.status() if SCHEDULER is not None
                              and hasattr(SCHEDULER, "status")
                              else {"enabled": False, "tasks": {}}),
                "base_url": rc.ORIGIN,
                "image_model": rc.IMAGE_MODEL_ID,
                "image_aliases": list(rc.IMAGE_ALIASES),
                "default_model": rc.DEFAULT_MODEL,
                "upstream_http": rc.upstream_timing_snapshot(),
            }
            if rc.configured_config(cfg):
                try:
                    out["overview"] = rc.overview(cfg)
                except rc.RaccoonError as exc:
                    out["overview_error"] = str(exc)
                try:
                    out["health"] = rc.health(cfg)
                except rc.RaccoonError as exc:
                    out["health_error"] = str(exc)
            return self._json(200, out)
        if path == "/admin/accounts":
            if not rc.configured_config(cfg):
                return self._error(503, "小浣熊出口未启用：请在面板打开「启用」。")
            data = rc.overview(cfg)
            return self._json(200, {"provider": "raccoon",
                                    "accounts": data.get("accounts") or [],
                                    "stats": data.get("stats") or {},
                                    "models": data.get("models") or [],
                                    "base_url": rc.ORIGIN})
        if path == "/admin/models":
            # 面板模型页专用：完整目录字段（context_window / max_tokens / credits /
            # billing_status / free_note / visible / 思考档位能力），不再从
            # overview.models 的 {id,name} 二次裁剪；model_entries 会按需 ensure_models。
            if not rc.configured_config(cfg):
                return self._error(503, "小浣熊出口未启用：请在面板打开「启用」。")
            entries = rc.model_entries(cfg)
            pool = rc.pool_for(cfg["accounts_dir"], trigger_auto=False)
            accounts = []
            for acct in list(pool.accounts):
                accounts.append({
                    "uid": acct.uid,
                    "nickname": acct.nickname or acct.uid,
                    "disabled": bool(acct.disabled),
                    "restricted": bool(acct.restricted()),
                    "models": len(acct.models or []),
                    "model_ids": [str(m.get("id") or "") for m in (acct.models or [])
                                  if isinstance(m, dict) and m.get("id")],
                    "disabled_models": list(acct.disabled_models or []),
                    "models_fetched_at": acct.models_fetched_at or 0.0,
                })
            return self._json(200, {
                "models": entries,
                "catalog": rc.models_meta(cfg),
                "accounts": accounts,
                "default_model": rc.DEFAULT_MODEL,
                "image_model": rc.IMAGE_MODEL_ID,
                "image_aliases": list(rc.IMAGE_ALIASES),
            })
        if path == "/admin/desktop/scan":
            return self._json(200, rc.desktop_scan(cfg))
        if path == "/admin/usage":
            try:
                limit = int((params.get("limit") or ["200"])[0])
            except (TypeError, ValueError):
                limit = 200
            rows = read_usage(limit)
            return self._json(200, {"rows": rows, "summary": usage_summary(rows),
                                    "live": _LIVE.snapshot()})
        return self._error(404, "unknown admin endpoint: %s" % path)

    def _public_origin(self):
        """外部访问来源（用于渲染 Stay 用户脚本里的网关地址）。

        优先使用 `RACCOON_PUBLIC_ORIGIN`（固定部署域名，不信任请求头）；未设置时
        才由 X-Forwarded-Proto + Host 推导，Host 必须符合 hostname[:port] 形态，
        不合法回落本机监听地址。
        """
        override = str(os.environ.get("RACCOON_PUBLIC_ORIGIN") or "").strip().rstrip("/")
        m = _ORIGIN_OVERRIDE_RE.match(override) if override else None
        if m and _valid_host_header(m.group(2)):
            return override
        proto = str(self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        if proto not in ("http", "https"):
            proto = "https" if hasattr(self.connection, "getpeercert") else "http"
        host = str(self.headers.get("Host") or "").strip()
        if not host or not _valid_host_header(host):
            try:
                host = "127.0.0.1:%d" % self.server.server_address[1]
            except Exception:
                host = "localhost"
        return "%s://%s" % (proto, host)

    def _claim_ticket_exchange(self, ticket):
        """Stay 用户脚本换票：一次性票据换该账号 access_token（只给官方页跨域读）。

        浏览器不能从本域给 xiaohuanxiong.com 写 cookie（RFC 6265），所以票据必须
        在官方页上下文里兑换：面板把票据放 URL hash / window.name，Stay 脚本读票据
        fetch 本接口拿 token 写 document.cookie。票据单次消费、短 TTL、绑定 uid；
        响应 CORS 精确限定 https://xiaohuanxiong.com。
        """
        # 未鉴权换票入口：用完即关（短连接），响应仍带精确 CORS
        self.close_connection = True
        cors = {"Access-Control-Allow-Origin": CLAIM_ORIGIN,
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer"}
        uid = _consume_claim_ticket(ticket)
        if not uid:
            return self._json(404, {"ok": False,
                                    "error": "领取票据无效或已过期，请回面板重新点「领取」"}, cors)
        cfg = rc.load_config(DATA_DIR)
        acct = rc.pool_for(cfg["accounts_dir"], trigger_auto=False).get(uid)
        if acct is None:
            return self._json(404, {"ok": False, "error": "账号不存在"}, cors)
        token = acct.access_token() or ""
        if not token:
            return self._json(409, {"ok": False,
                                    "error": "账号缺少 access_token，请重新导入或登录"}, cors)
        return self._json(200, {"ok": True, "uid": uid, "token": token}, cors)

    # ---- 管理面 POST ------------------------------------------------------

    def _admin_save_settings(self, cfg, payload, uid, uids):
        patch = payload.get("raccoon") if isinstance(payload.get("raccoon"), dict) else payload
        before = rc.load_config(DATA_DIR)
        after = rc.save_config(DATA_DIR, patch)
        if (before["models_ttl_seconds"] != after["models_ttl_seconds"]
                or before["include_upstream_hidden"] != after["include_upstream_hidden"]
                or before["enabled"] != after["enabled"]
                or before["images_enabled"] != after["images_enabled"]):
            rc.invalidate_models()
        rc.invalidate_overview()
        if "proxy_slots" in payload and isinstance(payload["proxy_slots"], list):
            # 面板回填的脱敏地址（user:***@host:port）按槽位 id 沿用落盘明文
            slots = raccoon_settings.set_proxy_slots(
                DATA_DIR, _merge_masked_slots(payload["proxy_slots"]))
            rc.drop_missing_bindings(DATA_DIR, slots)
        if isinstance(payload.get("model_reasoning_efforts"), dict):
            raccoon_settings.set_model_reasoning_efforts(
                DATA_DIR, payload["model_reasoning_efforts"])
        if "checkin_delay" in payload and isinstance(payload["checkin_delay"], (list, tuple)):
            lo, hi = payload["checkin_delay"][:2]
            raccoon_settings.set_checkin_delay_range(DATA_DIR, lo, hi)
        return {"ok": True, "raccoon": rc.masked_config(DATA_DIR)}

    def _admin_claim_ticket(self, cfg, payload, uid, uids):
        if not uid:
            return 400, self._error_payload("uid required")
        pool = rc.pool_for(cfg["accounts_dir"], trigger_auto=False)
        acct = pool.get(uid)
        if acct is None:
            return 404, self._error_payload("account not found")
        if acct.disabled or acct.needs_relogin or acct.restricted():
            return 409, self._error_payload("账号已停用/受限/需重新登录，不能签发领取票据")
        rc._ensure_token(acct, cfg)
        if not acct.access_token():
            return 409, self._error_payload("账号缺少 access_token，请重新导入或登录")
        ticket, ttl = _issue_claim_ticket(uid)
        return {
            "ok": True, "uid": uid, "ticket": ticket,
            "url": "%s#rc_ticket=%s" % (rc.CLAIM_PAGE, ticket),
            "expires_in": int(ttl),
        }

    def _admin_post_routes(self):
        """管理面 POST 路由表：path -> handler(cfg, payload, uid, uids)。

        handler 返回 dict（200）或 (status, dict) 表示非 200 响应。
        """
        def _test(cfg, payload, uid, uids):
            health = rc.health(cfg, force=True)
            data = rc.overview(cfg, force=True)
            return {"ok": True, "health": health,
                    "accounts": data.get("accounts") or [],
                    "stats": data.get("stats") or {}}

        def _oauth_start(cfg, payload, uid, uids):
            port = self.server.server_address[1] if self.server else PORT
            return rc.oauth_start(cfg, port)

        return {
            "/admin/settings": self._admin_save_settings,
            "/admin/test": _test,
            "/admin/desktop/import": lambda cfg, p, uid, uids: rc.desktop_import(cfg, p.get("paths")),
            "/admin/accounts/import": lambda cfg, p, uid, uids: rc.import_credentials(cfg, p),
            "/admin/accounts/oauth/start": _oauth_start,
            "/admin/accounts/oauth/poll": lambda cfg, p, uid, uids: rc.oauth_poll(cfg, p.get("session_id")),
            "/admin/accounts/oauth/callback": lambda cfg, p, uid, uids: rc.oauth_callback(
                cfg, p.get("session_id"), p.get("callback_url")),
            "/admin/keepalive": lambda cfg, p, uid, uids: rc.keepalive(cfg, uids=uids),
            "/admin/models/refresh": lambda cfg, p, uid, uids: rc.refresh_models(cfg),
            "/admin/credits/refresh": lambda cfg, p, uid, uids: rc.refresh_credits(cfg, uids=uids),
            "/admin/accounts/checkin": lambda cfg, p, uid, uids: rc.checkin(cfg, uid, uids=uids),
            "/admin/accounts/claim-ticket": self._admin_claim_ticket,
            "/admin/accounts/set-all": lambda cfg, p, uid, uids: rc.set_all(
                cfg, bool(p.get("enabled")), uids=uids,
                reason=str(p.get("reason") or "")),
            "/admin/accounts/credits": lambda cfg, p, uid, uids: rc.credit_detail(cfg, uid),
            "/admin/accounts/bind-device": lambda cfg, p, uid, uids: rc.bind_device(cfg, uid),
            "/admin/accounts/proxy": lambda cfg, p, uid, uids: rc.set_proxy_slot(cfg, uid, p.get("slot_id")),
            "/admin/accounts/note": lambda cfg, p, uid, uids: rc.set_note(cfg, uid, str(p.get("note") or "")),
            "/admin/accounts/group": lambda cfg, p, uid, uids: rc.set_group(cfg, uid, str(p.get("group") or "")),
            "/admin/accounts/weight": lambda cfg, p, uid, uids: rc.set_weight(cfg, uid, p.get("weight")),
            "/admin/accounts/reserve-credits": lambda cfg, p, uid, uids: rc.set_reserve_credits(
                cfg, uid, p.get("reserve_credits")),
            "/admin/accounts/disabled-models": lambda cfg, p, uid, uids: rc.set_disabled_models(
                cfg, uid, p.get("disabled_models")),
            "/admin/accounts/tasks": lambda cfg, p, uid, uids: rc.set_tasks_enabled(
                cfg, uid, bool(p.get("enabled"))),
            "/admin/accounts/test": lambda cfg, p, uid, uids: rc.test_account(cfg, uid),
            "/admin/accounts/enable": lambda cfg, p, uid, uids: rc.enable(cfg, uid),
            "/admin/accounts/disable": lambda cfg, p, uid, uids: rc.disable(
                cfg, uid, str(p.get("reason") or "manual disable")),
            "/admin/accounts/delete": lambda cfg, p, uid, uids: rc.remove(cfg, uid),
            "/admin/accounts/clear-cooldown": lambda cfg, p, uid, uids: rc.clear_cooldown(cfg, uid),
        }

    def _admin_post(self, path):
        payload = self._read_json(4 * 1024 * 1024)
        if not isinstance(payload, dict):
            payload = {}
        cfg = rc.load_config(DATA_DIR)
        uid = str(payload.get("uid") or "").strip()
        uids = payload.get("uids")
        if uids is not None and (not isinstance(uids, list) or not uids):
            return self._error(400, "uids must be a non-empty list")
        # 下面这些入口在「未启用」时也要能用（否则无法从零开始配置）
        if not rc.configured_config(cfg) and path not in _ADMIN_OPEN_PATHS:
            return self._error(503, "小浣熊出口未启用：请先在设置里打开「启用」。")
        handler = self._admin_post_routes().get(path)
        if handler is None:
            return self._error(404, "unknown admin endpoint: %s" % path)
        result = handler(cfg, payload, uid, uids)
        if isinstance(result, tuple):
            status, body = result
            return self._json(status, body)
        return self._json(200, result)


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    # listen backlog：默认 5 在突发连接（面板并发/多客户端同时进入）下会被拒或超时
    request_queue_size = 128

    def __init__(self, server_address, RequestHandlerClass, bind_and_activate=True):
        self._slots = threading.BoundedSemaphore(MAX_HANDLERS)
        super(ThreadingHTTPServer, self).__init__(
            server_address, RequestHandlerClass, bind_and_activate=bind_and_activate)

    def process_request(self, request, client_address):
        # 每连接一线程且原本无上限：慢连接/连接洪泛可堆出数千线程拖垮小机；
        # 抢不到名额的新连接直接 503 + Connection: close 并立即关闭 socket。
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\n"
                                b"Content-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super(ThreadingHTTPServer, self).process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super(ThreadingHTTPServer, self).process_request_thread(request, client_address)
        finally:
            self._slots.release()


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------

def main(argv=None):
    global HOST, PORT, API_KEY, ADMIN_PASSWORD, DATA_DIR, SCHEDULER
    parser = argparse.ArgumentParser(description="商汤小浣熊 → OpenAI 兼容网关")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--lan", action="store_true", help="监听 0.0.0.0")
    parser.add_argument("--api-key", default=API_KEY, help="OpenAI 侧 Bearer Key")
    parser.add_argument("--admin-password", default=ADMIN_PASSWORD, help="管理面板口令")
    parser.add_argument("--data-dir", default=DATA_DIR)
    parser.add_argument("--no-scheduler", action="store_true", help="不启动保活/签到定时器")
    args = parser.parse_args(argv)

    HOST = "0.0.0.0" if args.lan else args.host
    PORT = args.port
    API_KEY = str(args.api_key or "").strip()
    ADMIN_PASSWORD = str(args.admin_password or "").strip()
    DATA_DIR = os.path.abspath(os.path.expanduser(args.data_dir))
    os.environ["RACCOON_DATA_DIR"] = DATA_DIR
    os.makedirs(DATA_DIR, exist_ok=True)

    if not API_KEY:
        log("警告：未设置 API Key，/v1/* 免鉴权（公网部署请设 RACCOON_API_KEY）")
    if not ADMIN_PASSWORD:
        log("提示：未设置管理口令，管理面仅本机(环回)可访问")

    if _allow_insecure():
        log("!! 警告：RACCOON_ALLOW_INSECURE=1 已关闭 fail-closed 保护"
            "（启动自检 / 环回免鉴权 / 管理面 CSRF 校验），仅供排障，线上请勿开启")
    else:
        loopback = HOST in ("127.0.0.1", "::1", "localhost") or HOST.startswith("127.")
        missing = [name for name, val in (("RACCOON_API_KEY", API_KEY),
                                         ("RACCOON_ADMIN_PASSWORD", ADMIN_PASSWORD))
                   if not val]
        if missing and not loopback:
            log("拒绝启动：监听非回环地址 %s，但未设置 %s。"
                "暴露到网络时不能免鉴权——请补齐环境变量，或改回 --host 127.0.0.1；"
                "确实需要裸奔时设 RACCOON_ALLOW_INSECURE=1。"
                % (HOST, "、".join(missing)))
            return 2

    scheduler = None
    if not args.no_scheduler:
        try:
            import raccoon_scheduler
            scheduler = raccoon_scheduler.start(DATA_DIR, log=log)
            SCHEDULER = scheduler
        except Exception as exc:  # noqa: BLE001
            log("定时任务启动失败（不影响网关）：%r" % exc)

    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    log("raccoon2api-hub %s 已启动：http://%s:%d  数据目录 %s"
        % (VERSION, HOST, PORT, DATA_DIR))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log("收到中断，退出")
    finally:
        SCHEDULER = None
        if scheduler is not None:
            scheduler.stop()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

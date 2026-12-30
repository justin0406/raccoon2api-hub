# -*- coding: utf-8 -*-
"""测试用的假商汤小浣熊 (Raccoon) 上游服务。

模拟单进程版本用到的端点：
  - GET  /api/web/llm/v2/model_catalog
  - POST /api/web/llm/v2/chat/completions (SSE: 推理/工具/文本/usage/首帧报错/max_tokens 范围报错)
  - POST /api/web/llm/v2/images/gen
  - POST /api/web/llm/v2/images/edits (multipart/form-data)
  - POST /api/web/auth/v1/login_with_authorization_code
  - POST /api/web/auth/v1/refresh (支持 normal rotation 与 30 天 IAM 会话到顶短票)
  - GET  /api/web/auth/v1/user_info (支持 200901 IAM confirm required)
  - POST /api/web/auth/v1/iam/confirm
  - POST /api/web/auth/v1/devices_current_bind (支持 100002 已绑定响应)
  - POST /api/web/auth/v1/devices_current_heartbeat
  - GET  /api/web/points/v1/balance
  - GET  /api/web/points/v1/bills
  - POST /api/web/desktop/v1/login/points/grant
  - POST /api/web/mobile/v1/login/points/grant
  - POST /api/web/points/v2/daily-claim/prepare

文件名不以 `_test_` 开头，`tests/run_all.py` 不会把它当套件跑。
"""

import base64
import datetime
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_BEIJING = datetime.timezone(datetime.timedelta(hours=8))


def _beijing_today():
    return datetime.datetime.now(_BEIJING).strftime("%Y-%m-%d")


def _schema_has_cyclic_ref(schema):
    """独立实现：按 JSON Pointer 展开时若目标对象已在当前递归栈上即成环。"""
    def resolve(root, ref):
        if not ref.startswith("#"):
            return None
        if ref == "#":
            return root
        if not ref.startswith("#/"):
            return None
        cur = root
        for raw in ref[2:].split("/"):
            key = raw.replace("~1", "/").replace("~0", "~")
            if isinstance(cur, dict):
                if key not in cur:
                    return None
                cur = cur[key]
            elif isinstance(cur, list):
                if not key.isdigit() or int(key) >= len(cur):
                    return None
                cur = cur[int(key)]
            else:
                return None
        return cur if isinstance(cur, dict) else None

    def walk(node, stack_ids):
        if isinstance(node, list):
            return any(walk(v, stack_ids) for v in node)
        if not isinstance(node, dict):
            return False
        ref = node.get("$ref")
        if isinstance(ref, str) and ref:
            target = resolve(schema, ref)
            if isinstance(target, dict):
                tid = id(target)
                if tid in stack_ids:
                    return True
                if walk(target, stack_ids + (tid,)):
                    return True
        for key, value in node.items():
            if key == "$ref":
                continue
            if walk(value, stack_ids):
                return True
        return False

    return isinstance(schema, dict) and walk(schema, (id(schema),))

SAMPLE_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8"
    "/x8AAwMCAO+ip1sAAAAASUVORK5CYII="
)


def _b64url(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def make_jwt(sub="10086", exp_offset=7200, iss="https://xiaohuanxiong.com/auth",
             extra=None):
    """构造可供本地 JWT 解析器读取的测试 token（非真实签名）。"""
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    payload = {
        "sub": str(sub),
        "user_id": str(sub),
        "iss": iss,
        "iat": int(time.time()),
        "exp": int(time.time()) + int(exp_offset),
    }
    if isinstance(extra, dict):
        payload.update(extra)
    body = _b64url(json.dumps(payload).encode("utf-8"))
    return header + "." + body + ".fakesig"


class FakeRaccoonState(object):
    def __init__(self):
        self.uid = "10086"
        self.nickname = "小浣熊测试号"
        self.device_state = "unbound"
        self.device_id = "dev-rac-001"
        self.available_points = 1234.5
        self.daily_points = 300.0
        self.monthly_points = 500.0
        self.reward_points = 400.0
        self.topup_points = 34.5

        self.requests = []
        self.last_headers = None
        self.last_chat_headers = None
        self.last_chat_path = ""
        self.last_body = None
        self.last_raw_body = b""

        # 行为控制开关
        self.chat_text = "你好，我是小浣熊。"
        self.chat_reasoning = "先思考一下。"
        self.chat_tool_calls = None
        self.chat_tool_finish_reason = "tool_calls"  # 带工具调用时的 finish_reason
        self.chat_reject_cyclic_tools = False  # True 时带循环 $ref 工具 schema 回 400（plugins#3066）
        self.chat_force_cyclic_400 = False     # True 时无视 body 恒回 400 cyclic $ref（测重试上限）
        self.chat_bodies = []                 # 每次 chat 的请求体（含被 400 拒绝的那次）
        self.sse_first_frame_error = None  # 若设 dict，第一次 SSE 返回 HTTP 200 + 该错后自恢复
        self.max_tokens_range_once = False  # 第一次返回 max_tokens [1, 4096] 范围错后恢复
        self.chat_http_error = None         # (status, dict)
        self.chat_edge_denied_once = False  # 第一次回空 body 403 + X-TT-System-Error: 3（测 WAF 空 403）
        self.chat_finish_reason = "stop"    # 正常帧的 finish_reason
        self.empty_length_once = False      # 第一次返回空正文 + finish_reason=length（测额度吃光重试）
        self.restricted_once = False        # 第一次返回 429 账号级风控（测限制停放）
        self.silence_after_first = 0.0      # >0 时首帧后静默 N 秒（测静默期保活帧）
        self.stall_before_first = 0.0       # >0 时首帧前静默 N 秒（一次性，测正文超时重开）
        self.image_spend_points = 0.0       # >0 时每次生图后余额减少该值（测成本学习）
        self.oauth_refresh_cap = False      # True 时返回 < 300s 短票触发会话到顶
        self.refresh_error = None           # (status, dict)
        self.iam_confirm_required = False   # True 时第一次 /user_info 返回 200901
        self.iam_confirmed = False
        self.device_already_bound_error = False  # True 时 /devices_current_bind 返回 400 100002
        self.desktop_granted = True
        self.mobile_granted = True
        self.claim_token = "fake-claim-token"   # 非空 = 今日有待领取积分
        self.claim_points = 300.0
        self.setting_info_data = None        # dict 时 GET setting_info 返回 200 + data
        self.v1_bills_error = None           # (status, obj) 时 v1/bills 返回该错（测 v2 回退）
        self.v2_income_items = None          # 非 None 时 v2/bills 使用该列表
        self.chat_iam_confirm_required = False  # True 时 chat 未 confirm 前回 403/200901

        self.catalog_categories = [
            {
                "type": "旗舰模型",
                "models": [
                    {
                        "name": "raccoon-8c4485",
                        "display_name": "小浣熊旗舰",
                        "context_window": 131072,
                        "max_tokens": 8192,
                        "tags": ["thinking", "vision"],
                        "billing_multiplier": 1.0,
                        "visible": True,
                    },
                    {
                        "name": "sn-kimi-k3",
                        "display_name": "Kimi K3",
                        "context_window": 200000,
                        "max_tokens": 8192,
                        "tags": ["reasoning"],
                        "billing_multiplier": 0.5,
                        "billing_status": "limited_free",
                        "billing_status_note": "限免活动",
                        "visible": False,
                    },
                ],
            },
            {
                "type": "生图模型",
                "models": [
                    {
                        "name": "raccoon-image-gen",
                        "display_name": "小浣熊生图",
                        "context_window": 32768,
                        "max_tokens": 4096,
                        "tags": ["image"],
                        "billing_multiplier": 2.0,
                        "visible": True,
                    },
                ],
            },
        ]

        self.income_items = [
            {
                "biz_type": "daily_grant",
                "event_name": "桌面端每日积分",
                "points": 300,
                "created_at": "2026-12-09T09:00:00+08:00",
                "expire_at": int(time.time()) + 86400,
            },
            {
                "biz_type": "bonus",
                "event_name": "新人礼包",
                "points": 400,
                "created_at": "2026-12-08T10:00:00+08:00",
            },
        ]
        self.recent_items = [
            {
                "biz_type": "consume",
                "event_name": "对话消耗",
                "points": -12.5,
                "created_at": "2026-12-09T11:00:00+08:00",
            },
        ] + list(self.income_items)


def _make_handler(state):
    class Handler(BaseHTTPRequestHandler):

        def log_message(self, fmt, *args):
            pass

        def _send_json(self, status, obj):
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_sse(self, events, silence_after_first=0.0, stall_before_first=0.0):
            chunks = []
            for ev in events:
                if ev == "[DONE]":
                    chunks.append(b"data: [DONE]\n\n")
                else:
                    chunks.append(
                        ("data: " + json.dumps(ev, ensure_ascii=False) + "\n\n")
                        .encode("utf-8")
                    )
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            if stall_before_first:
                # 首帧前静默：连接先建好，网关在 body_timeout 后必须自己重开
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.flush()
                time.sleep(float(stall_before_first))
                try:
                    self.wfile.write(b"".join(chunks))
                except Exception:
                    pass
                return
            if silence_after_first:
                # 分块写 + 首帧后静默，模拟深度思考的上游
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(chunks[0])
                self.wfile.flush()
                time.sleep(float(silence_after_first))
                self.wfile.write(b"".join(chunks[1:]))
                return
            body = b"".join(chunks)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length > 0 else b""
            state.last_raw_body = raw
            state.last_headers = {k: v for k, v in self.headers.items()}
            try:
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception:
                parsed = None
            state.last_body = parsed
            return raw, parsed

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            state.requests.append(("GET", self.path))
            state.last_headers = {k: v for k, v in self.headers.items()}

            if path == "/api/web/llm/v2/model_catalog":
                self._send_json(200, {
                    "code": 0,
                    "data": {"categories": state.catalog_categories},
                })
                return

            if path == "/api/web/auth/v1/user_info":
                if state.iam_confirm_required and not state.iam_confirmed:
                    self._send_json(400, {
                        "code": 200901,
                        "message": "iam_confirm required",
                    })
                    return
                uid_out = state.uid
                auth_hdr = str(self.headers.get("Authorization") or "")
                if auth_hdr.lower().startswith("bearer "):
                    tok = auth_hdr[7:].strip()
                    parts = tok.split(".")
                    if len(parts) >= 2:
                        try:
                            pad = "=" * ((4 - len(parts[1]) % 4) % 4)
                            claims = json.loads(base64.urlsafe_b64decode(parts[1] + pad).decode("utf-8"))
                            sub = str(claims.get("sub") or "")
                            if sub and not sub.startswith("pu-") and not state.iam_confirm_required:
                                uid_out = sub
                        except Exception:
                            pass
                self._send_json(200, {
                    "code": 0,
                    "data": {
                        "id": uid_out,
                        "name": state.nickname,
                        "office_org_name": "测试组织",
                        "device_state": state.device_state,
                        "phone": "13812348000",
                    },
                })
                return

            if path == "/api/web/points/v1/balance":
                self._send_json(200, {
                    "code": 0,
                    "data": {
                        "available_points": state.available_points,
                        "daily_points": state.daily_points,
                        "monthly_points": state.monthly_points,
                        "reward_points": state.reward_points,
                        "topup_points": state.topup_points,
                    },
                })
                return

            if path == "/api/web/points/v1/bills":
                if state.v1_bills_error:
                    st, obj = state.v1_bills_error
                    self._send_json(st, obj)
                    return
                items = (state.income_items if "type=income" in self.path
                         else state.recent_items)
                self._send_json(200, {
                    "code": 0,
                    "data": {"items": items},
                })
                return

            if path == "/api/web/points/v2/bills":
                items = (state.v2_income_items if state.v2_income_items is not None
                         else state.income_items)
                self._send_json(200, {
                    "code": 0,
                    "data": {"items": items},
                })
                return

            if path == "/api/web/office/v3/setting_info":
                if state.setting_info_data is None:
                    self._send_json(404, {"code": 404, "message": "not found"})
                    return
                self._send_json(200, {"code": 0, "data": state.setting_info_data})
                return

            self._send_json(404, {"code": 404, "message": "not found"})

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            state.requests.append(("POST", self.path))
            raw, body = self._read_body()

            if path == "/api/web/auth/v1/login_with_authorization_code":
                code = str((body or {}).get("authorization_code") or "")
                if code == "bad_code":
                    self._send_json(400, {"code": "200035", "message": "invalid authorization code"})
                    return
                self._send_json(200, {
                    "code": 0,
                    "data": {
                        "user_id": state.uid,
                        "nickname": state.nickname,
                        "access_token": make_jwt(state.uid, exp_offset=7200),
                        "refresh_token": "rac-refresh-" + code,
                    },
                })
                return

            if path == "/api/web/auth/v1/refresh":
                if state.refresh_error:
                    st, obj = state.refresh_error
                    self._send_json(st, obj)
                    return
                exp_off = 120 if state.oauth_refresh_cap else 7200
                self._send_json(200, {
                    "code": 0,
                    "data": {
                        "access_token": make_jwt(state.uid, exp_offset=exp_off),
                        "refresh_token": "rac-refresh-rotated",
                    },
                })
                return

            if path == "/api/web/auth/v1/iam/confirm":
                state.iam_confirmed = True
                self._send_json(200, {"code": 0, "data": {"confirmed": True}})
                return

            if path == "/api/web/auth/v1/devices_current_bind":
                if state.device_already_bound_error:
                    self._send_json(400, {
                        "code": 100002,
                        "message": "device already bound mismatch",
                    })
                    return
                state.device_state = "bound"
                self._send_json(200, {
                    "code": 0,
                    "data": {"device_id": state.device_id, "bound": True},
                })
                return

            if path == "/api/web/auth/v1/devices_current_heartbeat":
                self._send_json(200, {"code": 0, "data": {"ok": True}})
                return

            if path == "/api/web/desktop/v1/login/points/grant":
                self._send_json(200, {
                    "code": 0,
                    "data": {"granted": bool(state.desktop_granted), "points": 300},
                })
                return

            if path == "/api/web/points/v2/daily-claim/prepare":
                self._send_json(200, {
                    "code": 0,
                    "data": {"claim_token": state.claim_token,
                             "points": state.claim_points,
                             "business_date": _beijing_today()},
                })
                return

            if path == "/api/web/mobile/v1/login/points/grant":
                self._send_json(200, {
                    "code": 0,
                    "data": {"granted": bool(state.mobile_granted), "points": 100},
                })
                return

            if path == "/api/web/llm/v2/images/gen":
                if state.image_spend_points:
                    state.available_points -= float(state.image_spend_points)
                prompt = str((body or {}).get("prompt") or "")
                fmt = str((body or {}).get("response_format") or "b64_json")
                item = ({"url": "https://cdn.xiaohuanxiong.com/fake-gen.png"}
                        if fmt == "url" else {"b64_json": SAMPLE_PNG_B64})
                item["revised_prompt"] = prompt
                self._send_json(200, {
                    "created": int(time.time()),
                    "data": [item],
                    "usage": {"total_tokens": 10},
                })
                return

            if path == "/api/web/llm/v2/images/edits":
                self._send_json(200, {
                    "created": int(time.time()),
                    "data": [{"b64_json": SAMPLE_PNG_B64}],
                })
                return

            if path in ("/api/web/llm/v2/chat/completions",
                        "/api/web/llm/v1/chat/completions"):
                state.last_chat_headers = dict(state.last_headers or {})
                state.last_chat_path = path
                state.chat_bodies.append(body)
                if state.chat_force_cyclic_400:
                    self._send_json(400, {
                        "error": {
                            "message": "tools[0].***.parameters contains cyclic $ref",
                            "type": "invalid_request_error",
                        },
                    })
                    return
                if state.chat_reject_cyclic_tools and isinstance(body, dict):
                    for tool in body.get("tools") or []:
                        fn = tool.get("function") if isinstance(tool, dict) else None
                        params = fn.get("parameters") if isinstance(fn, dict) else None
                        if isinstance(params, dict) and _schema_has_cyclic_ref(params):
                            self._send_json(400, {
                                "error": {
                                    "message": "tools[0].***.parameters contains cyclic $ref",
                                    "type": "invalid_request_error",
                                },
                            })
                            return
                if state.chat_iam_confirm_required and not state.iam_confirmed:
                    self._send_json(403, {"code": 200901, "message": "iam_confirm required"})
                    return
                if state.chat_edge_denied_once:
                    state.chat_edge_denied_once = False
                    self.send_response(403)
                    self.send_header("X-TT-System-Error", "3")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if state.restricted_once:
                    state.restricted_once = False
                    self._send_json(429, {"code": 200109, "message": "临时限制使用"})
                    return
                if state.chat_http_error:
                    st, obj = state.chat_http_error
                    self._send_json(st, obj)
                    return
                if state.max_tokens_range_once and int((body or {}).get("max_tokens") or 0) > 4096:
                    state.max_tokens_range_once = False
                    self._send_json(400, {
                        "error": {
                            "message": "max_tokens range must be [1, 4096]",
                            "type": "invalid_request_error",
                        },
                    })
                    return
                if state.sse_first_frame_error:
                    err = state.sse_first_frame_error
                    state.sse_first_frame_error = None
                    self._send_sse([err, "[DONE]"])
                    return

                model = (body or {}).get("model") or "raccoon-8c4485"
                empty_once = state.empty_length_once
                if empty_once:
                    state.empty_length_once = False
                text = "" if empty_once else state.chat_text
                finish = "length" if empty_once else state.chat_finish_reason
                if (body or {}).get("stream", True):
                    events = []
                    if state.chat_reasoning:
                        events.append({
                            "id": "chatcmpl-rac-1",
                            "object": "chat.completion.chunk",
                            "model": model,
                            "choices": [{"index": 0, "delta": {"reasoning_content": state.chat_reasoning}, "finish_reason": None}],
                        })
                    if state.chat_tool_calls:
                        events.append({
                            "id": "chatcmpl-rac-1",
                            "object": "chat.completion.chunk",
                            "model": model,
                            "choices": [{"index": 0, "delta": {"tool_calls": state.chat_tool_calls}, "finish_reason": state.chat_tool_finish_reason}],
                        })
                    else:
                        events.append({
                            "id": "chatcmpl-rac-1",
                            "object": "chat.completion.chunk",
                            "model": model,
                            "choices": [{"index": 0, "delta": {"content": text}, "finish_reason": finish}],
                        })
                    events.append({
                        "id": "chatcmpl-rac-1",
                        "object": "chat.completion.chunk",
                        "model": model,
                        "choices": [],
                        "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
                    })
                    events.append("[DONE]")
                    stall = float(state.stall_before_first or 0.0)
                    state.stall_before_first = 0.0
                    self._send_sse(events, silence_after_first=state.silence_after_first,
                                   stall_before_first=stall)
                else:
                    message = {"role": "assistant",
                               "content": None if state.chat_tool_calls else text}
                    if state.chat_tool_calls:
                        message["tool_calls"] = state.chat_tool_calls
                        finish = state.chat_tool_finish_reason
                    self._send_json(200, {
                        "id": "chatcmpl-rac-sync",
                        "object": "chat.completion",
                        "model": model,
                        "choices": [{"index": 0, "message": message, "finish_reason": finish}],
                        "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
                    })
                return

            self._send_json(404, {"code": 404, "message": "not found"})

    return Handler


def start_server():
    state = FakeRaccoonState()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
    # poll_interval 默认 0.5s：每个用例 shutdown 都要白等
    t = threading.Thread(target=srv.serve_forever, daemon=True,
                         kwargs={"poll_interval": 0.01})
    t.start()
    base = "http://127.0.0.1:%d" % srv.server_port
    return srv, state, base


def stop_server(srv):
    if srv is not None:
        srv.shutdown()
        srv.server_close()


def patch_raccoon_module(mod, base):
    """把 wb_raccoon 的上游常量改指到假服务器，并返回恢复函数。"""
    saved = (mod.ORIGIN, mod.LLM_BASE, mod.AUTH_BASE, mod.POINTS_BASE,
             mod.POINTS_V2_BASE, mod.CLAIM_PAGE)
    mod.ORIGIN = base
    mod.LLM_BASE = base + "/api/web/llm/v2"
    mod.AUTH_BASE = base + "/api/web/auth/v1"
    mod.POINTS_BASE = base + "/api/web/points/v1"
    mod.POINTS_V2_BASE = base + "/api/web/points/v2"
    mod.CLAIM_PAGE = base + "/"

    def restore():
        (mod.ORIGIN, mod.LLM_BASE, mod.AUTH_BASE, mod.POINTS_BASE,
         mod.POINTS_V2_BASE, mod.CLAIM_PAGE) = saved

    return restore

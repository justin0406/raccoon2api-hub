# -*- coding: utf-8 -*-
"""对话构建、SSE 首帧预读、流式转发与 open_chat。

从 ``raccoon_client.py`` 的原有 ``# ----`` 分节机械搬移而来；行为与拆分前逐字等价。
跨模块的纯工具/常量直接 import；测试会 monkeypatch 或存在循环依赖的名字经
``raccoon_client`` 晚绑定读取，保持拆分前「单模块全局命名空间」下 monkeypatch 的语义。
"""

import hashlib
import io
import json
import os
import queue
import random
import re
import secrets
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import raccoon_settings
import raccoon_sse

from raccoon_base import (
    BODY_TIMEOUT, BUSY_WAIT_SECONDS, CHAT_FIELD_ALLOWLIST, COMPACT_MIN_MAX_TOKENS,
    CREDIT_COOLDOWN, DEFAULTS, DEFAULT_MODEL, EDGE_DENIED_COOLDOWN, EP_CHAT, ERROR_BODY_MAX,
    HOURLY_LIMIT_DEFAULT,
    MAX_TOKENS_KEYS, RACCOON_THINKING_LEVELS, RATE_RETRY_BACKOFF_BASE, RATE_RETRY_BACKOFF_MAX,
    _MAX_TOKENS_RANGE_RE, _RACCOON_EFFORT_TO_LEVEL, _RACCOON_NO_DISABLE_MODELS, _THINK_TAG_RE,
    _sdk_client_headers, _update_message_digest, log,
)
from raccoon_config import accounts_path
from raccoon_errors import (
    CONTEXT_LIMIT_MESSAGE, RaccoonAuthError, RaccoonBadRequest, RaccoonBusy,
    RaccoonContextLimit, RaccoonError, RaccoonRejected, RaccoonRestricted, RaccoonServerError,
    RaccoonTimeout, RaccoonUnavailable, RaccoonUpstreamError,
)
from raccoon_http import (
    _classify_error, _classify_stream_text, _content_filter_signal, _context_limit_signal,
    _error_code, _error_text, _open_upstream, _raise_classified, _rejection_signal,
    _risk_control_code, _session_dead_signal, _upstream_record_body,
)


# ---------------------------------------------------------------------------
# 对话构建、SSE 首帧预读与流式转发
# ---------------------------------------------------------------------------

def _normalize_tool_choice(body):
    """按标准 OpenAI Chat Completions 规范规整 tool_choice。"""
    if not body.get("tools"):
        body.pop("tool_choice", None)
        return
    if "tool_choice" not in body:
        return
    tc = body.get("tool_choice")
    if isinstance(tc, str):
        val = tc.strip()
        if val.lower() in ("auto", "none", "required"):
            body["tool_choice"] = val.lower()
        elif val:
            body["tool_choice"] = {"type": "function", "function": {"name": val}}
        else:
            body.pop("tool_choice", None)
    elif isinstance(tc, dict):
        typ = str(tc.get("type") or "").strip().lower()
        if typ in ("auto", "none", "required"):
            body["tool_choice"] = typ
        elif typ == "function":
            fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
            name = str(fn.get("name") or tc.get("name") or "").strip()
            if name:
                body["tool_choice"] = {"type": "function", "function": {"name": name}}
            else:
                body.pop("tool_choice", None)
        else:
            body.pop("tool_choice", None)
    else:
        body.pop("tool_choice", None)


def _fold_max_tokens(body):
    """上游只认 max_tokens；max_completion_tokens / max_output_tokens 会被静默丢弃。"""
    folded = False
    for key in ("max_completion_tokens", "max_output_tokens"):
        if key not in body:
            continue
        val = body.pop(key)
        cur = body.get("max_tokens")
        cur_ok = isinstance(cur, (int, float)) and not isinstance(cur, bool)
        if not cur_ok and isinstance(val, (int, float)) and not isinstance(val, bool):
            body["max_tokens"] = int(val)
            folded = True
    return folded


#: 独立压缩指令（无工具时才算）与「<analysis>/<summary> 模板」的判定锚点。
_COMPACT_PHRASES = (
    "performing a compaction",
    "compact the conversation",
    "compact this conversation",
    "detailed summary of the conversation so far",
    "summarize the conversation so far",
)
_COMPACT_ANCHORS = (
    "conversation so far",
    "chronologically",
    "compaction",
    "detailed summary",
    "wrap your analysis",
)


def _msg_text(msg):
    """提取单条消息里的纯文本（content 字符串或 text / input_text 分块）。"""
    if not isinstance(msg, dict):
        return ""
    content = msg.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict) and part.get("type") in ("text", "input_text"):
                txt = part.get("text")
                if isinstance(txt, str):
                    parts.append(txt)
        return "\n".join(parts)
    return ""


def _has_md_compact_headers(low):
    return ("## primary request and intent" in low
            and "## key technical concepts" in low)


def _is_compaction_request(body):
    """识别客户端上下文压缩（compaction）请求。

    只看 system/developer 提示词与最后一条 agent 消息之后的尾部连续 user 消息，
    不扫早期历史与 tool 消息，避免压缩完成后的正常轮次、以及末尾是 tool 的
    正常工具循环被误判。
    """
    body = body or {}
    msgs = body.get("messages")
    if not isinstance(msgs, list) or not msgs:
        return False
    has_tools = bool(body.get("tools"))
    sys_parts = []
    last_user_idx = -1
    last_agent_idx = -1
    for idx, m in enumerate(msgs):
        if not isinstance(m, dict):
            continue
        role = m.get("role")
        if role in ("system", "developer"):
            sys_parts.append(_msg_text(m))
        elif role == "user":
            last_user_idx = idx
        elif role in ("assistant", "tool", "function"):
            last_agent_idx = idx
    sys_low = "\n".join(sys_parts).lower()
    trailing_low = "\n".join(
        _msg_text(m) for idx, m in enumerate(msgs)
        if idx > last_agent_idx and isinstance(m, dict) and m.get("role") == "user"
    ).lower()

    # 1) system / developer 提示词里的压缩指令
    if not has_tools and (
        ("<analysis>" in sys_low and "<summary>" in sys_low)
        or _has_md_compact_headers(sys_low)
        or any(p in sys_low for p in _COMPACT_PHRASES)
    ):
        return True
    if has_tools and last_user_idx > last_agent_idx and (
        ("<analysis>" in sys_low and "<summary>" in sys_low
         and any(a in sys_low for a in _COMPACT_ANCHORS))
        or _has_md_compact_headers(sys_low)
    ):
        return True

    # 2) 尾部连续 user 消息（兼容压缩指令后紧跟 <system-reminder> 附言）
    if trailing_low:
        if ("<analysis>" in trailing_low and "<summary>" in trailing_low
                and any(a in trailing_low for a in _COMPACT_ANCHORS)):
            return True
        if _has_md_compact_headers(trailing_low):
            return True
        if not has_tools and any(p in trailing_low for p in _COMPACT_PHRASES):
            return True
    return False


def _compaction_floor(body, cfg):
    """压缩请求的最小输出预算；非压缩请求或开关关闭时返回 0。"""
    raw = (cfg or {}).get("compact_min_max_tokens", COMPACT_MIN_MAX_TOKENS)
    try:
        floor = int(raw)
    except (TypeError, ValueError):
        floor = COMPACT_MIN_MAX_TOKENS
    if isinstance(raw, bool) or floor <= 0:
        return 0
    return floor if _is_compaction_request(body) else 0


def _request_mentions_analysis_tag(body):
    """system/developer 或尾部 user 显式要求 <analysis> 标签时，幻觉守卫要跳过。"""
    body = body or {}
    msgs = body.get("messages")
    if not isinstance(msgs, list) or not msgs:
        return False
    last_agent_idx = -1
    for idx, m in enumerate(msgs):
        if isinstance(m, dict) and m.get("role") in ("assistant", "tool", "function"):
            last_agent_idx = idx
    sys_low = "\n".join(
        _msg_text(m) for m in msgs
        if isinstance(m, dict) and m.get("role") in ("system", "developer")
    ).lower()
    trailing_low = "\n".join(
        _msg_text(m) for idx, m in enumerate(msgs)
        if idx > last_agent_idx and isinstance(m, dict) and m.get("role") == "user"
    ).lower()
    return ("<analysis>" in sys_low or "</analysis>" in sys_low
            or "<analysis>" in trailing_low or "</analysis>" in trailing_low)


def compact_guard_enabled(body, cfg):
    """伪压缩幻觉守卫是否对该请求生效（压缩请求 / 显式要 <analysis> 的一律跳过）。"""
    if not (cfg or {}).get("compact_hallucination_guard", True):
        return False
    return not (_is_compaction_request(body) or _request_mentions_analysis_tag(body))


def _output_floor(body, cfg):
    """max_tokens 的下限：压缩请求用压缩预算，其余回落常规下限。"""
    compact = _compaction_floor(body, cfg)
    if compact:
        return compact
    try:
        return int((cfg or {}).get("min_output_tokens", 2048))
    except (TypeError, ValueError):
        return 2048


def _apply_compaction_floor(body, cfg):
    """压缩请求只调大输出上限；绝不修改 messages / system / tools。"""
    target = _compaction_floor(body, cfg)
    if not target:
        return False
    changed = False
    for key in MAX_TOKENS_KEYS:
        if key not in body:
            continue
        cur = body.get(key)
        if (isinstance(cur, (int, float)) and not isinstance(cur, bool)
                and 0 < cur < target):
            body[key] = target
            changed = True
    if not any(k in body for k in MAX_TOKENS_KEYS):
        body["max_tokens"] = target
        changed = True
    return changed


def _apply_field_allowlist(body, cfg=None):
    """丢弃白名单外的顶层字段（上游对未知字段回 500 而不是 400）。"""
    extra = ()
    if isinstance(cfg, dict):
        raw_extra = cfg.get("chat_extra_fields")
        if isinstance(raw_extra, (list, tuple)):
            extra = tuple(str(x).strip() for x in raw_extra if str(x).strip())
        elif isinstance(raw_extra, str):
            extra = tuple(x.strip() for x in raw_extra.split(",") if x.strip())
    allowed = set(CHAT_FIELD_ALLOWLIST) | set(extra)
    dropped = [key for key in list(body) if key not in allowed]
    for key in dropped:
        body.pop(key, None)
    if "raccoon_thinking_level" in body:
        level = body.get("raccoon_thinking_level")
        if isinstance(level, str) and level.strip() in RACCOON_THINKING_LEVELS:
            body["raccoon_thinking_level"] = level.strip()
        else:
            # 档位值不在上游集合里：本地丢字段，不把 400 甩给上游。
            body.pop("raccoon_thinking_level", None)
            dropped.append("raccoon_thinking_level")
    if dropped:
        log("出站字段已按白名单丢弃：%s" % ", ".join(sorted(dropped)))
    return dropped


_LEGACY_THINKING_KEYS = ("reasoning_effort", "reasoningEffort", "reasoning", "thinking", "enable_thinking")


def _resolve_raccoon_thinking_meta(model, accounts_dir=None):
    """读取模型的思考能力（can_disable / raw_levels）；缺目录缓存时用已知模型兜底。"""
    mid = str(model or "").strip().lower()
    can_disable = mid not in _RACCOON_NO_DISABLE_MODELS
    raw_levels = []
    if mid and accounts_dir:
        try:
            cat_path = os.path.join(accounts_path(accounts_dir), "provider-catalog.json")
            if os.path.isfile(cat_path):
                with open(cat_path, encoding="utf-8") as fh:
                    doc = json.load(fh)
                meta_doc = doc.get("metadata") if isinstance(doc, dict) else None
                entry = meta_doc.get(mid) if isinstance(meta_doc, dict) else None
                reasoning = entry.get("reasoning") if isinstance(entry, dict) else None
                if isinstance(reasoning, dict):
                    if ("canDisableThinking" in reasoning
                            and reasoning["canDisableThinking"] is not None):
                        can_disable = bool(reasoning["canDisableThinking"])
                    if isinstance(reasoning.get("rawLevels"), list):
                        for value in reasoning["rawLevels"]:
                            lvl = str(value or "").strip().lower()
                            if lvl and lvl not in raw_levels:
                                raw_levels.append(lvl)
        except (OSError, TypeError, ValueError):
            pass
    return can_disable, raw_levels


def _lowest_raccoon_level(raw_levels):
    """模型不可关闭思考时，禁用请求回落到目录里最低的非关闭档位。"""
    for lvl in raw_levels or ():
        if lvl and lvl not in ("off", "none", "disabled", "false"):
            return lvl
    return "level_1"


def _has_high_and_max_raw_levels(raw_levels):
    return "level_4" in (raw_levels or ()) and "level_5" in (raw_levels or ())


def _apply_raccoon_sampling_constraints(body, model):
    """Pre-correct known sampling constraints (Kimi-K3) only when explicitly sent."""
    m = str(model or "").strip().lower()
    if "kimi-k3" not in m and "kimi_k3" not in m:
        return
    for key, want in (("top_p", 0.95), ("presence_penalty", 0), ("frequency_penalty", 0)):
        if key not in body:
            continue
        val = body[key]
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            continue
        if float(val) != float(want):
            body[key] = want


def _standard_rule_level(effort, raw_levels=()):
    if effort == "high" and _has_high_and_max_raw_levels(raw_levels):
        return "level_4"
    return "off" if effort == "none" else {
        "minimal": "level_1", "low": "level_1", "medium": "level_3",
        "high": "level_5", "xhigh": "level_5", "max": "level_5",
    }.get(effort, "level_3")


def _standard_effort(body, rule_input=False, raw_levels=()):
    """从显式标准参数取值；规则注入的 none 只作为回退，不覆盖客户端显式参数。"""
    block = body.get("thinking")
    if rule_input:
        effort = body.get("reasoning_effort")
    else:
        effort = body.get("reasoning_effort") or body.get("reasoningEffort")
        reasoning = body.get("reasoning")
        if not isinstance(reasoning, dict):
            reasoning = {}
        reasoning_effort = reasoning.get("effort")
        if isinstance(reasoning_effort, str) and reasoning_effort.strip():
            effort = reasoning_effort
        if effort is None:
            evidence = block if isinstance(block, (dict, str)) and block else body.get("enable_thinking")
            if isinstance(evidence, dict):
                kind = str(evidence.get("type") or "").strip().lower()
                effort = "off" if kind in ("disabled", "off", "none") else (
                    "medium" if kind in ("enabled", "adaptive") else "")
            elif isinstance(evidence, str):
                low = evidence.strip().lower()
                effort = "off" if low in ("disabled", "disable", "off", "none", "false", "0") else (
                    "medium" if low in ("enabled", "adaptive", "true", "1", "on", "yes") else effort)
            elif type(evidence) in (bool, int):
                effort = "medium" if evidence else "off"
    if isinstance(effort, str):
        value = effort.strip().lower()
        if value in ("1", "on", "yes"):
            return "level_3"
        if value == "high" and _has_high_and_max_raw_levels(raw_levels):
            return "level_4"
        return _RACCOON_EFFORT_TO_LEVEL.get(value)
    return _RACCOON_EFFORT_TO_LEVEL.get(str(effort or "").strip().lower()) if type(effort) in (bool, int) else None


def _normalize_thinking(body, rule=None, raw_levels=(), can_disable=True):
    """显式原生档位优先；规则/标准参数映射私有档位；原有直通开关保持原样。"""
    native_present = "raccoon_thinking_level" in body
    native = body.pop("raccoon_thinking_level", None)
    extra_present = "extra_body" in body
    extra_body = body.pop("extra_body", None)
    extra = extra_body if isinstance(extra_body, dict) else {}
    thinking = extra.get("thinking")
    # 独立的规则覆盖只在配置 override=true 时生效；原有直接开关继续直通。
    is_override = bool(body.pop("_rule_override", False))
    is_rule_none = bool(body.pop("_rule_none", False))
    caller_switch = extra_present and isinstance(thinking, dict) and not is_override and not is_rule_none
    rule = rule if isinstance(rule, dict) else {}
    native_level = native.strip() if isinstance(native, str) and native.strip() in RACCOON_THINKING_LEVELS else ""

    def finish_level(level):
        if level == "off" and not can_disable:
            level = _lowest_raccoon_level(raw_levels)
        body["raccoon_thinking_level"] = level
        for key in _LEGACY_THINKING_KEYS:
            body.pop(key, None)
        if extra_present:
            body["extra_body"] = extra
        return None

    level = _standard_effort(body, raw_levels=raw_levels)
    if native_present:
        if native_level:
            return finish_level(native_level)
        if not native_level:
            for key in _LEGACY_THINKING_KEYS:
                body.pop(key, None)
            if extra_present:
                body["extra_body"] = extra
        return None
    if caller_switch and not is_override:
        body["extra_body"] = extra
        return None
    if is_override and thinking == {"type": "disabled"}:
        extra = dict(extra)
        extra.pop("thinking", None)
        body["extra_body"] = extra
        return finish_level(_standard_rule_level(rule.get("effort"), raw_levels))
    if level:
        return finish_level(level)
    if extra_present:
        body["extra_body"] = extra
    for key in _LEGACY_THINKING_KEYS:
        body.pop(key, None)
    return None


def build_chat_body(payload, config=None):
    import raccoon_client as _rc
    from raccoon_msg_norm import (cleanup_orphan_tool_calls,
                                  merge_adjacent_tool_calls, normalize_roles,
                                  normalize_stop, normalize_tools,
                                  repack_tool_result_blocks,
                                  strip_replay_boundaries)
    cfg = config or DEFAULTS
    body = dict(payload or {})
    turn_title = str(body.pop("title", "") or "").strip()
    if cfg.get("strip_temperature", True):
        body.pop("temperature", None)
    body["stream"] = True
    if not str(body.get("model") or "").strip():
        body["model"] = DEFAULT_MODEL
    _fold_max_tokens(body)
    accounts_dir = (
        (cfg.get("accounts_dir") if isinstance(cfg, dict) else None)
        or raccoon_settings.accounts_dir()
    )
    thinking_can_disable, thinking_raw_levels = _resolve_raccoon_thinking_meta(
        body["model"], accounts_dir)
    caller_native = isinstance(body.get("extra_body"), dict) and isinstance(body["extra_body"].get("thinking"), dict) and "raccoon_thinking_level" not in body
    extra_input = bool(body.get("extra_body")) and not caller_native
    native_level = body.get("raccoon_thinking_level")
    has_native = isinstance(native_level, str) and native_level.strip() in RACCOON_THINKING_LEVELS
    applied_rule = raccoon_settings.apply_model_reasoning_effort(
        body, body["model"], accounts_dir=accounts_dir
    )
    rule = raccoon_settings.model_reasoning_efforts(accounts_dir).get(body["model"].strip().lower(), {})
    if applied_rule is not None:
        if rule.get("override") and not has_native:
            body["_rule_override"] = True
            if applied_rule != "none" and extra_input:
                # extra_body.thinking 来自我们写入，不是旧版直通客户端字段。
                body.get("extra_body", {}).pop("thinking", None)
            # override 的禁用同样按已验证的私有档位输出，避免与直通开关冲突。
            body.pop("thinking", None)
        elif applied_rule == "none" and not extra_input:
            body["_rule_none"] = True
        if has_native:
            body["raccoon_thinking_level"] = native_level.strip()
            body.pop("_rule_override", None)
        elif rule.get("override") and extra_input and not has_native:
            body["raccoon_thinking_level"] = _standard_rule_level(applied_rule, thinking_raw_levels)
            body.pop("_rule_override", None)
        elif caller_native and "raccoon_thinking_level" in body:
            # 规则经 settings 直接写入原生档位时，按目录 rawLevels 重算 high 映射。
            body["raccoon_thinking_level"] = _standard_rule_level(applied_rule, thinking_raw_levels)
    _apply_raccoon_sampling_constraints(body, body["model"])
    _normalize_thinking(body, rule, raw_levels=thinking_raw_levels,
                        can_disable=thinking_can_disable)
    if isinstance(body.get("messages"), list):
        msgs = normalize_roles(body["messages"])
        msgs = [m for m in msgs if isinstance(m, dict)]
        msgs, _ = merge_adjacent_tool_calls(msgs)
        msgs, _ = repack_tool_result_blocks(msgs)
        msgs, _ = cleanup_orphan_tool_calls(msgs)
        body["messages"] = strip_replay_boundaries(msgs)
        if compact_guard_enabled(body, cfg):
            from raccoon_compact_guard import sanitize_history
            body["messages"] = sanitize_history(body["messages"])
    normalize_tools(body)
    _normalize_tool_choice(body)
    normalize_stop(body)
    floor = int(cfg.get("min_output_tokens", 2048))
    if floor > 0:
        for key in MAX_TOKENS_KEYS:
            if key in body and isinstance(body[key], (int, float)) and not isinstance(body[key], bool):
                if float(body[key]) < floor:
                    body[key] = floor
    _apply_compaction_floor(body, cfg)
    if isinstance(body.get("thinking"), str) and _chat_url(
            {"stream": body.get("stream")}).startswith(_rc.LLM_BASE.rstrip("/") + "/v1/"):
        # 未映射的旧字符串别名仍走兼容开关，不让 v1 丢模板字段。
        raw = body.pop("thinking").strip().lower()
        extra = body.setdefault("extra_body", {})
        extra["thinking"] = {"type": "disabled" if raw in ("disabled", "disable", "off", "none", "false", "0") else "enabled"}
    _apply_field_allowlist(body, cfg)
    return body, turn_title


def _clamp_max_tokens(body, lo, hi, floor):
    out = dict(body)
    eff_lo = max(int(lo or 0), int(floor or 0))
    if hi and eff_lo > hi:
        eff_lo = int(hi)
    changed = False
    for key in ("max_tokens", "max_completion_tokens", "max_output_tokens"):
        val = out.get(key)
        if not isinstance(val, (int, float)) or isinstance(val, bool):
            continue
        if hi and val > hi:
            out[key] = int(hi)
            changed = True
        elif val < eff_lo:
            out[key] = int(eff_lo)
            changed = True
    return out, changed


def _max_tokens_range_from_error(msg):
    m = _MAX_TOKENS_RANGE_RE.search(str(msg or ""))
    if not m:
        return 0, 0
    try:
        lo, hi = int(m.group(1)), int(m.group(2))
        return (lo, hi) if hi > 0 else (0, 0)
    except ValueError:
        return 0, 0


def _wrap_json_as_sse(raw, requested_model):
    try:
        frame = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return None
    if not isinstance(frame, dict):
        return None
    if isinstance(frame.get("error"), dict):
        return frame
    if frame.get("code") not in (None, "", 0, "0"):
        return frame
    choices = frame.get("choices")
    if isinstance(choices, list) and choices:
        ch = choices[0]
        if isinstance(ch, dict) and isinstance(ch.get("message"), dict):
            msg = ch.pop("message")
            ch["delta"] = msg
            ch.setdefault("index", 0)
            if not ch.get("finish_reason"):
                ch["finish_reason"] = "stop"
    frame["object"] = "chat.completion.chunk"
    frame["model"] = requested_model
    sse_bytes = ("data: " + json.dumps(frame, ensure_ascii=False)
                 + "\n\ndata: [DONE]\n\n").encode("utf-8")
    return io.BytesIO(sse_bytes)


class _ReplayRaw(object):
    """把预读首帧缓冲与剩余上游流无缝拼成一个支持 readline() 的二进制流。"""

    def __init__(self, prefix_bytes, resp):
        self._buf = io.BytesIO(prefix_bytes) if prefix_bytes else None
        self._resp = resp

    def readline(self):
        if self._buf is not None:
            line = self._buf.readline()
            if line:
                return line
            self._buf = None
        if self._resp is None:
            return b""
        return self._resp.readline()

    def abort(self):
        """打断阻塞中的 readline：shutdown 底层 socket。

        直接 ``resp.close()`` 会等正在读的 pump 线程（http.client 的缓冲读持有锁）；
        deadline 到点时那可能一直等到上游下一个字节。shutdown 不持锁，能立刻让阻塞
        的 recv 返回 EOF，随后 close() 才会迅速完成。
        """
        resp = self._resp
        if resp is None:
            return
        try:
            fp = getattr(resp, "fp", None)
            raw = getattr(fp, "raw", None)
            sock = getattr(raw, "_sock", None)
            if sock is not None:
                sock.shutdown(socket.SHUT_RDWR)
        except Exception:  # noqa: BLE001 - 尽力而为，close 仍会兜底
            pass

    def close(self):
        if self._resp is not None:
            try:
                self._resp.close()
            except Exception:
                pass
            self._resp = None


class _HeartbeatRaw(object):
    """静默期补注释保活帧的底层流包装。

    为什么要它：urllib 传的 timeout 是 **socket 级**的（不是总超时），深度思考时
    上游可能静默数十秒；Caddy/CF 这类中间层对流空闲有自己的阈值，长时间无字节会
    断开。这里把 readline() 挪到后台线程，主线程按流式超时轮询：超过 heartbeat
    秒没有真实字节就吐一条 SSE 注释帧 `: keep-alive`。

    为什么安全：
    - 注释帧以 `:` 开头，没有 `data:` 前缀，OpenAI/Anthropic 客户端都按注释忽略；
      本项目的 scan_frame / anthropic 翻译层同样只认 `data:`，不受影响。
    - 帧边界由后台线程写入队列的顺序保证：每行都是完整一行，心跳只会插在两行
      之间，绝不会切断半行 JSON。
    - 只在**首个真实字节之后**才发心跳：首帧之前上游没响应属于连接建立阶段，
      发心跳会让客户端误以为请求已开始（首帧错误也就无法再回非流式错误体）。
    """

    QUEUE_MAXSIZE = 256

    def __init__(self, inner, interval, timeout=None, keepalive=b": keep-alive\n\n",
                 deadline=None):
        self._inner = inner
        # interval<=0 表示关闭心跳（此时退化成持续等待，不会插帧）
        try:
            self._interval = max(0.0, float(interval or 0.0))
        except (TypeError, ValueError):
            self._interval = 0.0
        self._heartbeat_on = self._interval > 0.0
        self._timeout = float(timeout) if timeout else None
        # 整个请求的墙钟 deadline（time.time() 绝对时间）；到点必须抛
        # RaccoonTimeout，不能把等待拖成 socket.timeout 后又被上层重试。
        self._deadline = float(deadline) if deadline is not None else None
        self._keepalive = keepalive
        # 有界队列：慢客户端不读时 pump 线程在这里被背压，不会把上游整条流堆进内存
        self._queue = queue.Queue(maxsize=self.QUEUE_MAXSIZE)
        self._stop = threading.Event()
        self._thread = None
        self._started = False
        self._saw_data = False
        self._closed = False

    def _put(self, item):
        """带超时的入队：队列满时轮询等待，_stop 置位后立刻放弃（避免 close 被堵住）。"""
        while not self._stop.is_set():
            try:
                self._queue.put(item, timeout=0.1)
                return True
            except queue.Full:
                continue
        return False

    def _pump(self):
        try:
            while not self._stop.is_set():
                line = self._inner.readline()
                if not line:
                    break
                if not self._put(("line", line)):
                    return
        except Exception as exc:  # noqa: BLE001 - 上游读失败交给主线程处理
            self._put(("error", exc))
        finally:
            self._put(("eof", None))

    def readline(self):
        if not self._started:
            self._started = True
            t = threading.Thread(target=self._pump, name="raccoon-sse-pump", daemon=True)
            self._thread = t
            t.start()
        read_deadline = (time.time() + self._timeout) if self._timeout else None
        while True:
            if self._deadline is not None and time.time() >= self._deadline:
                raise RaccoonTimeout(
                    "小浣熊调用超过总预算，已停止读取上游流", status=504)
            wait = self._interval if self._heartbeat_on else None
            if self._deadline is not None:
                remaining = self._deadline - time.time()
                if remaining <= 0:
                    raise RaccoonTimeout(
                        "小浣熊调用超过总预算，已停止读取上游流", status=504)
                wait = remaining if wait is None else min(wait, remaining)
            if read_deadline is not None:
                remaining = read_deadline - time.time()
                if remaining <= 0:
                    raise socket.timeout("read timed out")
                wait = remaining if wait is None else min(wait, remaining)
            try:
                kind, payload = self._queue.get(block=True, timeout=wait)
            except queue.Empty:
                if self._saw_data and self._heartbeat_on:
                    return self._keepalive
                continue
            if kind == "line":
                if not self._saw_data:
                    self._saw_data = True
                if read_deadline is not None:
                    read_deadline = time.time() + self._timeout
                return payload
            if kind == "error":
                raise payload
            return b""

    def close(self):
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        # 先打断阻塞在 read 上的 pump 线程（_ReplayRaw.abort），否则 resp.close()
        # 可能一直等到上游写出下一个字节/超时，deadline 收尾会被拖住。
        abort = getattr(self._inner, "abort", None)
        if callable(abort):
            try:
                abort()
            except Exception:  # noqa: BLE001
                pass
        try:
            self._inner.close()
        except Exception:
            pass
        t = self._thread
        if t is not None and t is not threading.current_thread():
            t.join(timeout=1.0)


class RaccoonStream(object):
    """小浣熊 SSE 流包装器，兼容 wb_proxy 的流式/非流式聚合与并发释放契约。"""

    def __init__(self, raw, model, acct, pool, deadline=None):
        self.raw = raw
        self.model = model
        self.acct = acct
        self.pool = pool
        #: 整个请求的墙钟 deadline（open_chat 的同名参数）；到点抛 RaccoonTimeout。
        self.deadline = deadline
        self._wb_billed_model = model
        self._done = False
        self._closed = False
        self._finish_sent = False
        self._success_noted = False
        self._usage = None
        self._created = int(time.time())

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.raw.close()
        except Exception:
            pass
        try:
            self.pool.release(self.acct)
        except Exception:
            pass

    def _note_stream_success(self):
        """流正常结束（读到 [DONE] 或上游 EOF）才记成功。

        open 成功就记账会把「重试层数相乘」的每次尝试都计进 hourly 预算；
        中途抛错 / 被客户端放弃的流不该算成功。
        """
        if self._success_noted:
            return
        self._success_noted = True
        try:
            self.pool.note_success(self.acct, model=self.model)
        except Exception:  # noqa: BLE001 - 记账失败不能影响已经吐出去的流
            pass

    def _chunk(self, delta, finish=None):
        payload = {
            "id": "chatcmpl-raccoon",
            "object": "chat.completion.chunk",
            "created": self._created,
            "model": self.model,
            "choices": [{"index": 0, "delta": delta or {}, "finish_reason": finish}],
        }
        raw = ("data: " + json.dumps(payload, ensure_ascii=False) + "\n\n").encode("utf-8")
        return raccoon_sse.Frame(raw, payload, raccoon_sse.KIND_DATA)

    def _check_deadline(self):
        if self.deadline is not None and time.time() >= self.deadline:
            raise RaccoonTimeout(
                "小浣熊调用超过总预算，已停止读取流式正文，请稍后重试", status=504)

    def __iter__(self):
        while not self._done:
            self._check_deadline()
            line = self.raw.readline()
            if not line:
                break
            self._check_deadline()
            stripped = line.strip()
            if stripped.startswith(b":"):
                # 保活注释帧：不解析，原样交给下游转发，别吞掉
                out_line = line if line.endswith(b"\n") else line + b"\n"
                yield raccoon_sse.Frame(out_line, None, raccoon_sse.KIND_COMMENT)
                continue
            if not stripped.startswith(b"data:"):
                continue
            data = stripped[5:].strip()
            if not data:
                continue
            text = data.decode("utf-8", "replace")
            if text == "[DONE]":
                self._done = True
                break
            try:
                payload = json.loads(text)
            except Exception:
                continue
            if not isinstance(payload, dict):
                continue
            if isinstance(payload.get("error"), dict):
                err = payload["error"]
                msg = str(err.get("message") or text)[:300]
                frame_low = text.lower()
                msg_low = msg.lower()
                if ((_content_filter_signal(frame_low) or _rejection_signal(msg_low))
                        and not _session_dead_signal(msg_low)):
                    raise RaccoonRejected(
                        "上游内容审核拒答（账号未受影响，未重试）", status=403,
                        code=str(err.get("code") or err.get("type") or "") or None)
                if _context_limit_signal(frame_low):
                    raise RaccoonContextLimit(CONTEXT_LIMIT_MESSAGE, status=400,
                                              code="context_length_exceeded")
                raise RaccoonUpstreamError(msg, status=502)
            if payload.get("code") not in (None, "", 0, "0"):
                msg = str(payload.get("message") or payload.get("msg") or text)[:300]
                frame_low = text.lower()
                msg_low = msg.lower()
                if ((_content_filter_signal(frame_low) or _rejection_signal(msg_low))
                        and not _session_dead_signal(msg_low)):
                    raise RaccoonRejected(
                        "上游内容审核拒答（账号未受影响，未重试）", status=403,
                        code=str(payload.get("code")))
                if _context_limit_signal(frame_low):
                    raise RaccoonContextLimit(CONTEXT_LIMIT_MESSAGE, status=400,
                                              code="context_length_exceeded")
                raise RaccoonUpstreamError(msg, status=502, code=str(payload.get("code")))
            usage = payload.get("usage")
            if isinstance(usage, dict):
                self._usage = usage
            choices = payload.get("choices")
            if isinstance(choices, list) and choices:
                choice = choices[0] if isinstance(choices[0], dict) else {}
                delta = choice.get("delta")
                if not isinstance(delta, dict):
                    msg_obj = choice.get("message")
                    delta = dict(msg_obj) if isinstance(msg_obj, dict) else {}
                else:
                    delta = dict(delta)
                if isinstance(delta.get("reasoning_content"), str):
                    delta["reasoning_content"] = _THINK_TAG_RE.sub(
                        "", delta["reasoning_content"])
                # 流式 tool_calls 增量里空占位的 function.name 会让客户端覆盖已收到的
                # 工具名（niyou PR #276 / v2.9.4）；只删空 name 与空列表，其余原样保留。
                _tool_calls = delta.get("tool_calls")
                if isinstance(_tool_calls, list):
                    if not _tool_calls:
                        delta.pop("tool_calls", None)
                    else:
                        for _tc in _tool_calls:
                            _fn = _tc.get("function") if isinstance(_tc, dict) else None
                            if isinstance(_fn, dict) and _fn.get("name") == "":
                                del _fn["name"]
                out = {
                    "id": payload.get("id") or "chatcmpl-raccoon",
                    "object": "chat.completion.chunk",
                    "created": int(payload.get("created") or self._created),
                    "model": self.model,
                    "choices": [{
                        "index": choice.get("index", 0),
                        "delta": delta,
                        "finish_reason": choice.get("finish_reason"),
                    }],
                }
                raw = ("data: " + json.dumps(out, ensure_ascii=False) + "\n\n").encode("utf-8")
                yield raccoon_sse.Frame(raw, out, raccoon_sse.KIND_DATA)
                if choice.get("finish_reason"):
                    self._finish_sent = True
        # 读循环正常结束（[DONE] 或上游 EOF）才算一次成功调用；中途抛错或被
        # 客户端放弃（GeneratorExit）都不会走到这里。
        self._note_stream_success()
        if not self._finish_sent:
            yield self._chunk({}, "stop")
        if self._usage:
            usage_payload = {
                "id": "chatcmpl-raccoon",
                "object": "chat.completion.chunk",
                "created": self._created,
                "model": self.model,
                "choices": [{"index": 0, "delta": {}, "finish_reason": None}],
                "usage": self._usage,
            }
            raw = ("data: " + json.dumps(usage_payload, ensure_ascii=False)
                   + "\n\n").encode("utf-8")
            yield raccoon_sse.Frame(raw, usage_payload, raccoon_sse.KIND_DATA)
        yield raccoon_sse.Frame(b"data: [DONE]\n\n", None, raccoon_sse.KIND_DONE)


def _peek_first_sse_frame(resp, deadline=None):
    """预读上游 SSE 直到首个完整 data: 帧，返回 (peeked_bytes, first_frame_dict_or_none, is_done)。

    传入 `deadline`（time.time() 绝对时间）时，每次 readline 前把底层 socket 超时
    收紧到剩余预算：建连后的首帧等待同样受总预算约束，不会拖过 deadline。
    """
    chunks = []
    data_lines = []
    sock = None
    orig_timeout = None
    if deadline is not None:
        try:
            sock = resp.fp.raw._sock
            orig_timeout = sock.gettimeout()
        except Exception:  # noqa: BLE001 - 拿不到底层 socket 时只做时间检查
            sock = None
    while True:
        if deadline is not None:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise socket.timeout("首帧预读超过请求总预算")
            if sock is not None:
                try:
                    # 不能放宽原有的单次读超时（body_timeout）：取两者较小值
                    sock.settimeout(remaining if orig_timeout is None
                                    else min(orig_timeout, remaining))
                except OSError:
                    sock = None
        line = resp.readline()
        if not line:
            break
        chunks.append(line)
        trimmed = line.decode("utf-8", "replace").rstrip("\r\n")
        if trimmed == "":
            if data_lines:
                break
        elif trimmed.startswith("data:"):
            data_lines.append(trimmed[5:].strip())
            # 某些上游单行发一条 JSON 后没有立刻写空行也尝试解一下
            joined = "\n".join(data_lines)
            if joined == "[DONE]":
                break
            try:
                parsed = json.loads(joined)
                if isinstance(parsed, dict):
                    return b"".join(chunks), parsed, False
            except Exception:
                pass
    peeked = b"".join(chunks)
    if not data_lines:
        return peeked, None, False
    joined = "\n".join(data_lines).strip()
    if joined == "[DONE]":
        return peeked, None, True
    try:
        parsed = json.loads(joined)
        return peeked, parsed if isinstance(parsed, dict) else None, False
    except Exception:
        return peeked, None, False


def _safe_header_title(title):
    """X-RACCOON-Title 取值：上游网关只收可打印 ASCII（≤32 字符）。

    原始用户文本里的中文 / CRLF / 控制字符会被网关以 502
    ``Header 'X-RACCOON-Title' has invalid value`` 拒绝（nircikt 0.4.27
    实测）；纯非 ASCII 或清洗后为空则回退官方会话默认值 ``Box-Agent``，
    空输入返回空串（调用方不发该头）。
    """
    raw = str(title or "")
    if not raw.strip():
        return ""
    cleaned = re.sub(r"[\r\n\t]+", " ", raw)
    cleaned = re.sub(r"[^\x20-\x7e]", "", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()[:32].strip()
    return cleaned or "Box-Agent"


def _first_user_text(body):
    """对话首条 user 消息的纯文本（用于 X-RACCOON-Title 兜底）。"""
    try:
        for message in (body or {}).get("messages") or []:
            if isinstance(message, dict) and message.get("role") == "user":
                return _msg_text(message)
    except Exception:  # noqa: BLE001
        pass
    return ""


def _uuidish(seed):
    """由 seed 生成稳定的 UUID v4 形状 id（36 字符），跨进程重启不变。"""
    raw = hashlib.sha256(seed.encode("utf-8", "replace")).digest()[:16]
    b = bytearray(raw)
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    h = bytes(b).hex()
    return "%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])


def _conversation_session_id(uid, body):
    """X-RACCOON-Session-ID：UUID 形状（36 字符），同一会话稳定。

    形状对齐官方 Magpie raccoon 插件 0.1.50（#1569 `cec32dee` 的 `uuidish`）
    与 nircikt 0.4.27 的 2027-01-01 桌面端 1.3.9 MITM 抓包（seq 309/310/320/335
    为 UUID 形状）；此前本地用 niyou #171 的 `sess-0-<8hex>` 与两来源都不符。
    由 uid + 首条 user 消息的轻量指纹（SHA-256 前 32 位，文本全文参与、图片块
    只取长度与首尾各 64 字符）派生，不保存用户文本、无状态、跨重启稳定。
    """
    digest = hashlib.sha256()
    found = False
    try:
        for message in (body or {}).get("messages") or []:
            if isinstance(message, dict) and message.get("role") == "user":
                _update_message_digest(digest, "user", message.get("content"))
                found = True
                break
    except Exception:  # noqa: BLE001
        found = False
    if not found:
        digest = hashlib.sha256(b"default")
    return _uuidish("raccoon-session|%s|%s" % (uid, digest.hexdigest()[:32]))


def _conversation_turn_id(session_id, body):
    """X-RACCOON-Turn-ID：``<session>-turn-<user 消息数>``。

    官方 Magpie raccoon 0.1.50（#1569 的 ``turnOf``）同款：同一轮用户消息里的
    工具调用步骤共享同一个 Turn-ID，下一条 user 消息才自增；不再每个 HTTP
    请求换一个新 UUID（否则 10 步工具循环看起来像 10 个新轮次）。
    """
    if not session_id:
        return ""
    users = 0
    try:
        for message in (body or {}).get("messages") or []:
            if isinstance(message, dict) and message.get("role") == "user":
                users += 1
    except Exception:  # noqa: BLE001
        users = 0
    if users <= 0:
        return ""
    return "%s-turn-%d" % (session_id, users)


def _chat_url(body, base=None):
    """非流式走同源 /llm/v1，流式留在配置基址（默认 /llm/v2）。

    2026-12-15 实测（rsfree/xhx2api 41afa37，本机复验）：v2 被 200109 锁住期间，
    同源 v1 的非流式仍可用且不扣积分，OpenAI 形状（usage / reasoning / tools）齐全；
    但 v1 的 SSE 是坏的，所以只有 stream!=true 才切。基址不以 /v2 结尾时不猜路径。
    """
    import raccoon_client as _rc
    base = (base or _rc.LLM_BASE).rstrip("/")
    if not (body or {}).get("stream") and base.endswith("/v2"):
        base = base[:-3] + "/v1"
    return base + EP_CHAT


def _client_chat_once(acct, body, cfg, requested_model, turn_title="", deadline=None):
    import raccoon_client as _rc
    url = _chat_url(body)
    headers = _rc._auth_headers(acct, cfg)
    # chat SDK 路径不携带控制面的设备 ID（避免 dict.update 保留 _auth_headers 写入的头）。
    for key in [k for k in headers if str(k).lower() == "x-client-device-id"]:
        headers.pop(key, None)
    headers.update(_sdk_client_headers(cfg))
    session_id = _conversation_session_id(acct.uid, body)
    turn_id = _conversation_turn_id(session_id, body)
    headers.update({
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Cache-Control": "no-cache",
        "Accept-Encoding": "identity",
    })
    if session_id:
        headers["X-RACCOON-Session-ID"] = session_id
    if turn_id:
        headers["X-RACCOON-Turn-ID"] = turn_id
    # 主对话不再发 X-RACCOON-Call-Kind：官方插件 0.1.50 发 session_turn，
    # 1.3.9 MITM（nircikt seq 309/310/320/335）主对话不带（仅 title_generate
    # 等辅助调用带），本仓旧值 "main" 两个来源都没有。任务形态（PR #2650）
    # 同样不带该头。
    title = _safe_header_title(turn_title) or _safe_header_title(_first_user_text(body))
    if title:
        headers["X-RACCOON-Title"] = title
    raw_body = json.dumps(body, ensure_ascii=False).encode("utf-8")
    #: 正文超时优先（流式=首帧后的相邻数据空闲）；配 0 时回落到流式总超时。
    body_timeout = float(cfg.get("body_timeout_seconds", BODY_TIMEOUT) or 0.0)
    timeout = body_timeout if body_timeout > 0.0 else float(
        cfg.get("stream_timeout_seconds", 600.0))
    op_timeout = timeout
    if deadline is not None:
        # 总预算也约束建连等待：单次 socket 超时不得超过剩余预算
        remaining = deadline - time.time()
        if remaining <= 0:
            raise RaccoonTimeout("小浣熊调用超过总预算，已放弃连接上游", status=504)
        timeout = min(timeout, max(0.05, remaining))
    try:
        resp = _open_upstream("POST", url, headers=headers, body=raw_body,
                                   timeout=timeout,
                                   proxy=getattr(acct, "proxy", ""))
    except urllib.error.HTTPError as exc:
        try:
            err_raw = exc.read(ERROR_BODY_MAX)
        except Exception:
            err_raw = b""
        err_text = err_raw.decode("utf-8", "replace")
        msg = _error_text(err_raw) or ("HTTP %d" % exc.code)
        kind = _classify_error(exc.code, err_text)
        if kind == "edge_denied":
            # 诊断用：火山 WAF 拦截时带 X-TT-System-Error: 3 / Proxy-Status。
            try:
                edge_hdr = str(exc.headers.get("X-TT-System-Error") or "").strip()
                if edge_hdr:
                    msg = "%s [X-TT-System-Error: %s]" % (msg, edge_hdr)
            except Exception:  # noqa: BLE001
                pass
        _raise_classified(kind, exc.code, msg,
                          code=(_error_code(err_raw)
                                or _risk_control_code(err_text) or None))
    except (urllib.error.URLError, socket.timeout, TimeoutError,
            ConnectionError, OSError) as exc:
        reason = getattr(exc, "reason", None) or exc
        raise RaccoonUnavailable("连不上小浣熊：%s" % reason)

    ct = str(resp.headers.get("Content-Type") or "").lower()
    if "event-stream" not in ct:
        try:
            body_started = time.perf_counter()
            full = resp.read(8 * 1024 * 1024)
            _upstream_record_body(url, time.perf_counter() - body_started)
        except (socket.timeout, TimeoutError) as exc:
            raise RaccoonTimeout("上游非流式响应超时：%s" % exc)
        except (ConnectionError, OSError) as exc:
            raise RaccoonUnavailable("小浣熊连接中断：%s" % exc)
        finally:
            try:
                resp.close()
            except Exception:
                pass
        wrapped = _wrap_json_as_sse(full, requested_model)
        if isinstance(wrapped, dict):
            raw_str = json.dumps(wrapped, ensure_ascii=False)
            kind = _classify_stream_text(raw_str)
            if kind == "none":
                kind = "server"
            _raise_classified(
                kind,
                403 if kind in ("rejected", "model_denied") else (
                    429 if kind in ("plan_limit", "soft_rate") else 502),
                _error_text(raw_str.encode("utf-8")),
                code=(_error_code(wrapped)
                      or _risk_control_code(raw_str) or None))
        if wrapped is None:
            raise RaccoonServerError("上游非流式响应无法解析", status=502)
        return RaccoonStream(wrapped, requested_model, acct, acct.pool,
                                  deadline=deadline)

    try:
        body_started = time.perf_counter()
        peeked, first_obj, is_done = _peek_first_sse_frame(resp, deadline=deadline)
        _upstream_record_body(url, time.perf_counter() - body_started)
    except (socket.timeout, TimeoutError) as exc:
        try:
            resp.close()
        except Exception:
            pass
        raise RaccoonTimeout("上游首帧超时：%s" % exc)
    if not peeked and not first_obj and not is_done:
        try:
            resp.close()
        except Exception:
            pass
        raise RaccoonUpstreamError("上游返回空流", status=502, code="EMPTY_STREAM")
    if isinstance(first_obj, dict):
        if isinstance(first_obj.get("error"), dict) or first_obj.get("code") not in (None, "", 0, "0"):
            try:
                resp.close()
            except Exception:
                pass
            raw_str = json.dumps(first_obj, ensure_ascii=False)
            kind = _classify_stream_text(raw_str)
            if kind == "none":
                kind = "server"
            status = 403 if kind in ("rejected", "model_denied") else (
                429 if kind in ("plan_limit", "soft_rate") else (
                    401 if kind == "session_dead" else 502))
            _raise_classified(kind, status, _error_text(raw_str.encode("utf-8")),
                              code=(_error_code(first_obj)
                                    or _risk_control_code(raw_str) or None))
    # 首帧已读到：把 socket 超时恢复成原始单次读超时（body_timeout/stream_timeout），
    # 之后的总预算由 _HeartbeatRaw 的 deadline 约束（否则空闲超时会提前变成 deadline 截断）。
    try:
        resp.fp.raw._sock.settimeout(op_timeout)
    except Exception:  # noqa: BLE001
        pass
    raw = _HeartbeatRaw(
        _ReplayRaw(peeked, resp),
        float(cfg.get("stream_heartbeat_seconds", 15.0)), deadline=deadline)
    return RaccoonStream(raw, requested_model, acct, acct.pool, deadline=deadline)


def _rate_retry_backoff(attempt, deadline=None):
    base = min(RATE_RETRY_BACKOFF_MAX,
               RATE_RETRY_BACKOFF_BASE * (2 ** min(max(0, int(attempt) - 1), 3)))
    delay = base * random.uniform(0.8, 1.2)
    if deadline is not None:
        # 退避不能把总预算睡过去
        delay = min(delay, max(0.0, deadline - time.time()))
    if delay > 0.0:
        time.sleep(delay)
    return delay


def open_chat(config, body, session_key=None, allowed_accounts=None, turn_title="",
              exclude_accounts=None, deadline=None):
    """打开一个对话流；`deadline`（time.time() 绝对时间）是整个请求的总预算。

    它同时覆盖「换号/重试拿到流」与「读取流式正文」两个阶段：返回的
    ``RaccoonStream``（以及底层 ``_HeartbeatRaw``）都持有同一个 deadline，超过后
    抛 ``RaccoonTimeout``（504）由调用方收尾，不会静默截断。不再靠「重试层数相乘」
    决定最坏耗时。
    """
    import raccoon_client as _rc
    from raccoon_msg_norm import (cyclic_ref_model_known, is_cyclic_ref_error,
                                  remember_cyclic_ref_model, uncycle_cyclic_tools)
    pool = _rc.pool_for(config["accounts_dir"])
    requested_model = str(body.get("model") or DEFAULT_MODEL)
    exclude = set(exclude_accounts or ())
    last_error = None
    wait_budget = float(config.get("busy_wait_seconds", BUSY_WAIT_SECONDS))
    wait_deadline = time.time() + wait_budget
    max_rounds = max(3, len(pool.accounts) + 1)
    rounds = 0
    rate_retries = 0

    def _over_budget():
        return deadline is not None and time.time() >= deadline

    while rounds < max_rounds:
        if _over_budget():
            raise RaccoonTimeout(
                "小浣熊调用超过总预算，已放弃换号重试，请稍后重试", status=504)
        acct = pool.pick(model=requested_model, session_key=session_key,
                         exclude=exclude, allowed_accounts=allowed_accounts)
        if acct is None:
            busy = pool.busy_accounts(exclude=exclude, allowed_accounts=allowed_accounts)
            remaining = wait_deadline - time.time()
            if deadline is not None:
                remaining = min(remaining, deadline - time.time())
            if busy and remaining > 0.05:
                pool.wait_for_slot(min(remaining, 0.5))
                continue
            if busy and last_error is None:
                raise RaccoonBusy(
                    "小浣熊 %d 个账号并发已满，请稍后重试" % len(busy), status=429)
            limited = pool.hourly_limited_accounts(
                exclude=exclude, allowed_accounts=allowed_accounts)
            if limited and last_error is None:
                raise RaccoonBusy(
                    "小浣熊 %d 个账号已达每小时成功调用预算（hourly_limit=%d），请稍后重试"
                    % (len(limited), int(config.get("hourly_limit", HOURLY_LIMIT_DEFAULT) or 0)),
                    status=429)
            break
        if not pool.acquire(acct):
            # 没抢到名额：等一次释放通知再试，避免高并发下空转把 2C 机器 CPU 打满
            pool.wait_for_slot(0.05)
            continue
        rounds += 1
        req_body = dict(body)
        try:
            _rc._ensure_token(acct, config)
            served_model = acct.model_for(requested_model) if hasattr(acct, "model_for") else requested_model
            if not served_model:
                # 选中后目录刷新为不含该模型：本号不接单，换下一个（上游会给默认模型回 200）
                pool.release(acct)
                exclude.add(acct.uid)
                last_error = RaccoonBadRequest(
                    "账号目录不含模型 %s，已换下一个账号" % requested_model,
                    status=400, code="model_not_found")
                continue
            req_body["model"] = served_model
            if cyclic_ref_model_known(served_model):
                # 该上游模型已拒绝过循环 $ref：后续请求先截断再发，不再白撞一次 400
                #（uncycle_cyclic_tools 幂等，非循环工具不动）。
                precut = uncycle_cyclic_tools(req_body)
                if precut is not None:
                    req_body = precut
            clamped_once = False
            auth_retried = False
            timeout_retried = False
            iam_retried = False
            while True:
                if _over_budget():
                    raise RaccoonTimeout(
                        "小浣熊调用超过总预算，已放弃重试，请稍后重试", status=504)
                try:
                    stream = _rc._client_chat_once(
                        acct, req_body, config, requested_model, turn_title=turn_title,
                        deadline=deadline)
                    # 成功记账挪到流正常结束之后（见 RaccoonStream.__iter__）：
                    # open 成功就记会把重试的 hourly 预算双计。
                    acct.mark_model_usable(requested_model)
                    if session_key:
                        pool.bind_session(session_key, acct.uid)
                    if timeout_retried:
                        # 让用量记录能标出「上游中断自动重试」（niyou #103）
                        try:
                            stream.auto_retry = True
                        except Exception:  # noqa: BLE001
                            pass
                    return stream, acct, requested_model
                except RaccoonBadRequest as exc:
                    lo, hi = _max_tokens_range_from_error(str(exc))
                    if (not clamped_once) and (lo or hi):
                        new_body, changed = _clamp_max_tokens(
                            req_body, lo, hi, _output_floor(req_body, config))
                        if changed:
                            req_body = new_body
                            clamped_once = True
                            continue
                    if is_cyclic_ref_error(str(exc)):
                        cut_body = uncycle_cyclic_tools(req_body)
                        if cut_body is not None:
                            # 同账号原地重放一次（官方 magpie 0.1.47）；截断后已无环，
                            # 若上游仍 400 则 uncycle 返回 None，不会再次 continue。
                            req_body = cut_body
                            remember_cyclic_ref_model(served_model)
                            continue
                    raise
                except RaccoonAuthError:
                    if not auth_retried and acct.can_refresh():
                        auth_retried = True
                        _rc._ensure_token(acct, config, force=True)
                        continue
                    raise
                except RaccoonTimeout:
                    # 无正文超时：同账号同模型先重开一次，仍超时再交给外层换号
                    if not timeout_retried:
                        timeout_retried = True
                        continue
                    raise
                except RaccoonServerError as exc:
                    # 200901 iam_confirm_required：原地 /iam/confirm 后用同一 token
                    # 重放一次（不刷 refresh、不换号）；确认失败或仍报错再走外层。
                    if not iam_retried and _rc._is_iam_confirm_required(exc):
                        iam_retried = True
                        try:
                            _rc.confirm_iam(acct.access_token(), config,
                                            proxy=getattr(acct, "proxy", ""))
                        except RaccoonError:
                            raise exc
                        continue
                    raise
        except RaccoonBadRequest:
            pool.release(acct)
            raise
        except RaccoonRejected:
            # 内容/策略拒答：账号无辜，直接回客户端，不冷却、不换号、不重放
            pool.release(acct)
            raise
        except RaccoonAuthError as exc:
            pool.note_auth_failure(acct, str(exc))
            pool.release(acct)
            exclude.add(acct.uid)
            last_error = exc
        except RaccoonBusy as exc:
            if getattr(exc, "code", "") == "UPSTREAM_EDGE_DENIED":
                # 空 body 403（WAF 拦出口 IP）：短软冷却，不计 429 阶梯、不罚登录态
                pool.note_error(acct, str(exc), soft=True,
                                cooldown=float(config.get("edge_cooldown_seconds",
                                                          EDGE_DENIED_COOLDOWN)))
            else:
                pool.note_rate_limit(acct, str(exc), model=requested_model)
            pool.release(acct)
            exclude.add(acct.uid)
            last_error = exc
            if getattr(exc, "code", "") != "UPSTREAM_EDGE_DENIED":
                rate_retries += 1
                if rounds < max_rounds and len(exclude) < len(pool.accounts):
                    _rate_retry_backoff(rate_retries, deadline=deadline)
        except RaccoonUpstreamError as exc:
            is_rate = exc.code != "CREDIT_EXHAUSTED" and exc.status == 429
            if exc.code == "CREDIT_EXHAUSTED":
                cooldown = float(config.get("credit_cooldown_seconds", CREDIT_COOLDOWN))
                pool.note_error(acct, str(exc), soft=True, cooldown=cooldown)
            elif is_rate:
                pool.note_rate_limit(acct, str(exc), model=requested_model)
            elif exc.code == "EMPTY_STREAM":
                acct.last_error = str(exc)[:200]
            else:
                pool.note_error(acct, str(exc))
            pool.release(acct)
            exclude.add(acct.uid)
            last_error = exc
            if is_rate:
                rate_retries += 1
                if rounds < max_rounds and len(exclude) < len(pool.accounts):
                    _rate_retry_backoff(rate_retries, deadline=deadline)
        except RaccoonUnavailable as exc:
            acct.last_error = str(exc)[:200]
            pool.release(acct)
            exclude.add(acct.uid)
            last_error = exc
        except RaccoonRestricted as exc:
            if getattr(exc, "code", "") == "200114":
                # 200114 模型服务被拒：短软冷却（cool_until 默认 30m），
                # 不写 4h restricted_until 连坐同号 v1 非流式/控制面。
                pool.note_model_denied(acct, str(exc))
            elif not acct.restricted():
                pool.note_restriction(acct, str(exc), code=getattr(exc, "code", ""))
            pool.release(acct)
            exclude.add(acct.uid)
            last_error = exc
        except RaccoonTimeout as exc:
            # 超时按软错误记：不计 err_count（3 次即 600s 冷却），但仍然换号
            pool.note_error(acct, str(exc), soft=True)
            pool.release(acct)
            exclude.add(acct.uid)
            last_error = exc
        except RaccoonError as exc:
            if isinstance(exc, RaccoonServerError) and not getattr(exc, "retryable", True):
                pool.release(acct)
                raise
            pool.note_error(acct, str(exc))
            pool.release(acct)
            exclude.add(acct.uid)
            last_error = exc
        except Exception:
            pool.release(acct)
            raise
    if last_error is not None:
        raise last_error
    if requested_model:
        enabled_accounts = [a for a in pool.accounts if not a.disabled]
        if enabled_accounts and not any(a.has_model(requested_model) for a in enabled_accounts):
            raise RaccoonBadRequest(
                "当前池中没有账号提供模型 %s（不支持的模型不会静默回落到默认模型）" % requested_model,
                status=400, code="model_not_found")
    raise RaccoonUnavailable(
        "没有可用的小浣熊账号：请在看板「账号」页添加并启用至少一个账号。")

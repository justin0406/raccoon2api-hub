# -*- coding: utf-8 -*-
"""OpenAI SSE 帧的统一解析模型（R-09 / R-19）。

``Frame`` 是 ``bytes`` 的子类：本身可以直接 write / startswith / len（兼容所有
按字节处理帧的旧调用方），同时携带一次解析结果：

    frame.raw   原始字节（普通 bytes）
    frame.obj   解析后的 JSON 对象（dict）或 None
    frame.kind  "data" | "comment" | "done" | "other"

``RaccoonStream`` 产出携带已解析 chunk 的 ``Frame``；下游 scan_frame /
aggregate_stream / translate_stream / GuardedStream 直接复用 ``frame.obj``，
同一帧不再被 json.loads 多遍。对普通 bytes 输入（测试或其他调用方）仍按原语义
宽松解析，结果等价。

本模块零依赖（只用标准库），不 import raccoon_client。
"""

import json

KIND_DATA = "data"
KIND_COMMENT = "comment"
KIND_DONE = "done"
KIND_OTHER = "other"

_DONE_LINE = b"data: [DONE]"


def classify_raw(raw):
    """按原始字节判断帧类别（仅在未显式给 kind 时使用）。"""
    raw = raw if isinstance(raw, bytes) else bytes(raw or b"")
    stripped = raw.strip()
    if not stripped:
        return KIND_OTHER
    if raw.startswith(b":") or stripped.startswith(b":"):
        return KIND_COMMENT
    if stripped == _DONE_LINE:
        return KIND_DONE
    if stripped.startswith(b"data:"):
        return KIND_DATA
    for line in stripped.split(b"\n"):
        if line.strip().startswith(b"data:"):
            return KIND_DATA
    return KIND_OTHER


class Frame(bytes):
    """一帧 SSE：`Frame(raw, obj, kind)`；本身即 bytes（内容等于 raw）。"""

    def __new__(cls, raw=b"", obj=None, kind=None):
        if type(raw) is bytes:
            raw_bytes = raw
        else:
            raw_bytes = bytes(raw or b"")
        self = bytes.__new__(cls, raw_bytes)
        self.obj = obj
        self.kind = kind if kind is not None else classify_raw(raw_bytes)
        return self

    @property
    def raw(self):
        return bytes(self)

    def __repr__(self):
        return "Frame(kind=%r, obj=%s)" % (
            self.kind, type(self.obj).__name__ if self.obj is not None else "None")


def parse_data_line(line):
    """解析一行 data: 负载；非 data / 空 / [DONE] / 非法 JSON / 非 dict 返回 None。"""
    stripped = line.strip() if isinstance(line, (bytes, bytearray)) else bytes(line or b"").strip()
    if not stripped.startswith(b"data:"):
        return None
    data = stripped[5:].strip()
    if not data or data == b"[DONE]":
        return None
    try:
        parsed = json.loads(data.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001 - 帧解析必须宽松，绝不抛
        return None
    return parsed if isinstance(parsed, dict) else None


def decode_lines(raw):
    """把一帧原始 SSE 拆成 [(原始行, 解析出的 dict 或 None)]。

    与旧 compact_guard._decode_lines / scan_frame 的逐行语义一致：保留所有原始
    行（含非 data 行），data 行解析失败或为 [DONE] 时为 None。
    """
    out = []
    raw_bytes = raw if isinstance(raw, bytes) else bytes(raw or b"")
    for line in raw_bytes.split(b"\n"):
        out.append((line, parse_data_line(line)))
    return out


def frame_objects(raw):
    """返回一帧里解析出的 OpenAI chunk dict 列表。

    raw 是 ``Frame`` 且带 dict 的 ``obj`` 时直接复用（零解析）；否则回退逐行解析。
    comment / done / [DONE] / 非 JSON 帧返回空列表。
    """
    if isinstance(raw, Frame):
        if isinstance(raw.obj, dict):
            return [raw.obj]
        return []
    out = []
    for _line, obj in decode_lines(raw):
        if obj is not None:
            out.append(obj)
    return out


def choice_delta(obj):
    """从 chunk dict 取 (choice, delta)；缺失/类型不符时返回 ({}, {})。"""
    if not isinstance(obj, dict):
        return {}, {}
    choices = obj.get("choices")
    if not isinstance(choices, list) or not choices:
        return {}, {}
    choice = choices[0] if isinstance(choices[0], dict) else {}
    delta = choice.get("delta")
    if not isinstance(delta, dict):
        return choice, {}
    return choice, delta


def frame_delta(obj):
    """从 chunk dict 提取 (content, reasoning, finish, usage, tool_calls)。

    语义与旧 scan_frame 一致：content 只取 str；reasoning 拼接
    reasoning_content 与 reasoning 两个字段；finish 转 str；usage 仅 dict。
    """
    content = reasoning = finish = ""
    usage = None
    calls = None
    if not isinstance(obj, dict):
        return content, reasoning, finish, usage, calls
    if isinstance(obj.get("usage"), dict):
        usage = obj["usage"]
    choice, delta = choice_delta(obj)
    if choice.get("finish_reason"):
        finish = str(choice["finish_reason"])
    if not delta:
        return content, reasoning, finish, usage, calls
    if isinstance(delta.get("content"), str):
        content = delta["content"]
    for key in ("reasoning_content", "reasoning"):
        if isinstance(delta.get(key), str):
            reasoning += delta[key]
    if isinstance(delta.get("tool_calls"), list):
        calls = delta["tool_calls"]
    return content, reasoning, finish, usage, calls


def scan_frame(raw):
    """从一帧 SSE 取出 (content, reasoning, finish_reason, usage)；解析失败返回空。"""
    content = reasoning = finish = ""
    usage = None
    for obj in frame_objects(raw):
        c, r, f, u, _calls = frame_delta(obj)
        content += c
        reasoning += r
        if f:
            finish = f
        if u:
            usage = u
    return content, reasoning, finish, usage


def frame_text(raw):
    """从一帧里取 (content, reasoning)；解析失败一律返回空串。"""
    content = reasoning = ""
    for obj in frame_objects(raw):
        c, r, _finish, _usage, _calls = frame_delta(obj)
        content += c
        reasoning += r
    return content, reasoning


def strip_delta_keys(obj, keys):
    """返回 (去掉 delta 指定字段的 chunk 副本, changed)；不修改入参。"""
    if not isinstance(obj, dict):
        return obj, False
    choices = obj.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return obj, False
    choice = choices[0]
    delta = choice.get("delta")
    if not isinstance(delta, dict):
        return obj, False
    if not any(key in delta for key in keys):
        return obj, False
    new_delta = {k: v for k, v in delta.items() if k not in keys}
    new_choice = dict(choice)
    new_choice["delta"] = new_delta
    new_choices = list(choices)
    new_choices[0] = new_choice
    new_obj = dict(obj)
    new_obj["choices"] = new_choices
    return new_obj, True

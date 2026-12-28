# -*- coding: utf-8 -*-
"""Anthropic Messages 协议 ⇄ OpenAI Chat Completions 纯翻译层。

只做协议翻译，鉴权 / 配额 / 账号池 / 日志全部复用网关主链路（与 `ShourGG/xhx-manager`
的 routers/anthropic.py 同一思路）。上游只提供 OpenAI 形状，所以：

- 请求：Anthropic ``system`` + ``messages`` + ``tools`` + ``tool_choice`` → OpenAI 形状；
  ``thinking`` 原样透传，由 `raccoon_client._normalize_thinking` 翻成唯一生效的
  ``extra_body.thinking.type``；
- 响应：OpenAI ``chat.completion`` → Anthropic ``message``（thinking / text / tool_use 块）；
- 流式：OpenAI SSE chunk → Anthropic 事件流（message_start / content_block_* /
  message_delta / message_stop），**必须以终止事件收尾**。

本模块不 import raccoon_client，避免循环依赖；只操作 dict / JSON。
"""

import json

import raccoon_sse

DEFAULT_MAX_TOKENS = 4096


def _text_of(content):
    """把 Anthropic 的 str / block 列表压成纯文本。"""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and block.get("type") == "text":
                parts.append(str(block.get("text") or ""))
        return "".join(parts)
    return str(content)


def _image_block_to_openai(block):
    src = block.get("source") if isinstance(block, dict) else None
    if not isinstance(src, dict):
        return None
    kind = str(src.get("type") or "").strip().lower()
    if kind == "base64":
        media = str(src.get("media_type") or "image/png").strip() or "image/png"
        data = str(src.get("data") or "").strip()
        if not data:
            return None
        return {"type": "image_url",
                "image_url": {"url": "data:%s;base64,%s" % (media, data)}}
    if kind == "url":
        url = str(src.get("url") or "").strip()
        if not url:
            return None
        return {"type": "image_url", "image_url": {"url": url}}
    return None


def _blocks_to_content(blocks):
    """Anthropic content block 列表 → OpenAI content（str 或多模态数组）。"""
    out = []
    for block in blocks:
        if isinstance(block, str):
            out.append({"type": "text", "text": block})
            continue
        if not isinstance(block, dict):
            continue
        btype = str(block.get("type") or "").strip().lower()
        if btype == "text":
            out.append({"type": "text", "text": str(block.get("text") or "")})
        elif btype == "image":
            converted = _image_block_to_openai(block)
            if converted:
                out.append(converted)
        elif btype == "thinking":
            continue  # 上游没有 thinking 输入通道，历史思考块直接丢弃
    if not out:
        return ""
    if len(out) == 1 and out[0].get("type") == "text":
        return out[0]["text"]
    return out


def _tool_result_text(block):
    content = block.get("content")
    if isinstance(content, list):
        return _text_of(content)
    if content is None:
        return ""
    return str(content)


def to_chat_payload(payload, default_model=""):
    """Anthropic ``/v1/messages`` 请求体 → OpenAI chat payload（再交给 build_chat_body）。"""
    if not isinstance(payload, dict):
        raise ValueError("请求体必须是 JSON 对象")
    messages = []
    system_text = _text_of(payload.get("system"))
    if system_text.strip():
        messages.append({"role": "system", "content": system_text})

    raw_messages = payload.get("messages")
    if not isinstance(raw_messages, list) or not raw_messages:
        raise ValueError("messages 必须是非空数组")
    for msg in raw_messages:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "user").strip().lower()
        if role not in ("user", "assistant", "system", "tool"):
            role = "user"
        content = msg.get("content")
        blocks = content if isinstance(content, list) else (
            [{"type": "text", "text": content}] if content is not None else [])

        tool_calls = []
        tool_results = []
        for block in blocks:
            if not isinstance(block, dict):
                continue
            btype = str(block.get("type") or "").strip().lower()
            if btype == "tool_use":
                arguments = block.get("input")
                if not isinstance(arguments, str):
                    try:
                        arguments = json.dumps(arguments if arguments is not None else {},
                                               ensure_ascii=False)
                    except Exception:  # noqa: BLE001
                        arguments = "{}"
                tool_calls.append({
                    "id": str(block.get("id") or ""),
                    "type": "function",
                    "function": {"name": str(block.get("name") or ""),
                                 "arguments": arguments},
                })
            elif btype == "tool_result":
                tool_results.append({
                    "role": "tool",
                    "tool_call_id": str(block.get("tool_use_id") or ""),
                    "content": _tool_result_text(block),
                })

        text_content = _blocks_to_content(blocks)
        if isinstance(text_content, str):
            has_text = bool(text_content.strip())
        else:
            has_text = bool(text_content)
        if role == "assistant" and tool_calls:
            entry = {"role": "assistant", "content": text_content or None,
                     "tool_calls": tool_calls}
            messages.append(entry)
        elif role == "tool":
            messages.append({"role": "tool",
                             "tool_call_id": str(msg.get("tool_call_id") or ""),
                             "content": text_content})
        elif has_text or not tool_results:
            # 只有 tool_result 的 user 轮不补空消息，避免多出一条空 user 轮
            messages.append({"role": role, "content": text_content})
        messages.extend(tool_results)

    out = {
        "model": str(payload.get("model") or default_model or ""),
        "messages": messages,
        "stream": bool(payload.get("stream")),
    }
    max_tokens = payload.get("max_tokens")
    if isinstance(max_tokens, (int, float)) and not isinstance(max_tokens, bool):
        out["max_tokens"] = int(max_tokens)
    else:
        out["max_tokens"] = DEFAULT_MAX_TOKENS
    for src, dst in (("temperature", "temperature"), ("top_p", "top_p"),
                     ("top_k", "top_k")):
        val = payload.get(src)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            out[dst] = val
    stop_sequences = payload.get("stop_sequences")
    if isinstance(stop_sequences, list) and stop_sequences:
        out["stop"] = [str(x) for x in stop_sequences]
    tools = payload.get("tools")
    if isinstance(tools, list) and tools:
        converted = []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = str(tool.get("name") or "").strip()
            if not name:
                continue
            schema = tool.get("input_schema")
            if not isinstance(schema, dict):
                schema = {"type": "object", "properties": {}}
            converted.append({
                "type": "function",
                "function": {
                    "name": name,
                    "description": str(tool.get("description") or ""),
                    "parameters": schema,
                },
            })
        if converted:
            out["tools"] = converted
    choice = payload.get("tool_choice")
    if isinstance(choice, dict):
        ctype = str(choice.get("type") or "").strip().lower()
        if ctype == "auto":
            out["tool_choice"] = "auto"
        elif ctype == "any":
            out["tool_choice"] = "required"
        elif ctype == "none":
            out["tool_choice"] = "none"
        elif ctype == "tool" and str(choice.get("name") or "").strip():
            out["tool_choice"] = {"type": "function",
                                  "function": {"name": str(choice["name"]).strip()}}
    thinking = payload.get("thinking")
    if isinstance(thinking, dict) and str(thinking.get("type") or "").strip():
        out["thinking"] = {"type": str(thinking.get("type")).strip().lower()}
    metadata = payload.get("metadata")
    if isinstance(metadata, dict) and str(metadata.get("user_id") or "").strip():
        out["user"] = str(metadata["user_id"]).strip()
    return out


_STOP_REASONS = {
    "stop": "end_turn",
    "length": "max_tokens",
    "tool_calls": "tool_use",
    "function_call": "tool_use",
    "content_filter": "end_turn",
}


def _parse_arguments(raw):
    text = raw if isinstance(raw, str) else ""
    if not text.strip():
        return {}
    try:
        parsed = json.loads(text)
    except Exception:  # noqa: BLE001
        return {}
    return parsed if isinstance(parsed, dict) else {}


def from_chat_response(result, model=""):
    """OpenAI ``chat.completion`` → Anthropic ``message``。"""
    if not isinstance(result, dict):
        raise ValueError("上游响应不是对象")
    choices = result.get("choices")
    choice = choices[0] if isinstance(choices, list) and choices else {}
    message = choice.get("message") if isinstance(choice.get("message"), dict) else {}
    blocks = []
    reasoning = message.get("reasoning_content") or message.get("reasoning")
    if isinstance(reasoning, str) and reasoning.strip():
        blocks.append({"type": "thinking", "thinking": reasoning})
    content = message.get("content")
    if isinstance(content, str) and content:
        blocks.append({"type": "text", "text": content})
    calls = message.get("tool_calls")
    if isinstance(calls, list):
        for call in calls:
            if not isinstance(call, dict):
                continue
            fn = call.get("function") if isinstance(call.get("function"), dict) else {}
            blocks.append({
                "type": "tool_use",
                "id": str(call.get("id") or ""),
                "name": str(fn.get("name") or ""),
                "input": _parse_arguments(fn.get("arguments")),
            })
    if not blocks:
        blocks.append({"type": "text", "text": ""})
    usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}
    finish = str(choice.get("finish_reason") or "stop")
    stop_reason = _STOP_REASONS.get(finish, "end_turn")
    # 上游偶发已产出 tool_calls 却仍给 finish_reason=stop（niyou b6318da）：
    # Claude 客户端按 stop_reason 决定是否执行工具，已有 tool_use 块时必须报 tool_use。
    if stop_reason == "end_turn" and any(
            isinstance(block, dict) and block.get("type") == "tool_use" for block in blocks):
        stop_reason = "tool_use"
    return {
        "id": "msg_%s" % str(result.get("id") or "raccoon"),
        "type": "message",
        "role": "assistant",
        "model": model or str(result.get("model") or ""),
        "content": blocks,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {
            "input_tokens": int(usage.get("prompt_tokens") or 0),
            "output_tokens": int(usage.get("completion_tokens") or 0),
        },
    }


def count_tokens(payload):
    """本地估算 input_tokens（上游没有 count_tokens 端点）。"""
    if not isinstance(payload, dict):
        return {"input_tokens": 0}
    total = 0
    total += len(_text_of(payload.get("system"))) // 3
    messages = payload.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            total += 4  # 每条消息的结构开销
            content = msg.get("content")
            if isinstance(content, list):
                for block in content:
                    if not isinstance(block, dict):
                        continue
                    btype = str(block.get("type") or "").lower()
                    if btype == "text":
                        total += len(str(block.get("text") or "")) // 3
                    elif btype == "image":
                        total += 1500
                    elif btype == "tool_use":
                        total += len(json.dumps(block.get("input") or {},
                                                ensure_ascii=False)) // 3
                    elif btype == "tool_result":
                        total += len(_tool_result_text(block)) // 3
            else:
                total += len(str(content or "")) // 3
    tools = payload.get("tools")
    if isinstance(tools, list):
        for tool in tools:
            if isinstance(tool, dict):
                total += len(json.dumps(tool, ensure_ascii=False)) // 4
    return {"input_tokens": max(1, int(total))}


def _sse(event, data):
    return ("event: %s\ndata: %s\n\n" % (event, json.dumps(data, ensure_ascii=False))).encode("utf-8")


def _iter_frames(frames):
    """把 RaccoonStream 的帧拆成 OpenAI chunk dict 或保活注释帧（bytes）。

    `:` 开头的保活注释帧原样产出（bytes），交给上层透传——深度思考静默数十秒时
    Anthropic 面不能零字节，否则 Caddy/CF/客户端会按空闲断连。非 data 行仍跳过。
    RaccoonStream 的 Frame 直接复用已解析 obj，不再二次 json.loads。
    """
    for raw in frames:
        if not raw:
            continue
        if isinstance(raw, raccoon_sse.Frame):
            if raw.kind == raccoon_sse.KIND_COMMENT:
                yield raw
            elif isinstance(raw.obj, dict):
                yield raw.obj
            continue
        raw_bytes = raw if isinstance(raw, (bytes, bytearray)) else str(raw).encode("utf-8")
        if raw_bytes.startswith(b":"):
            yield bytes(raw_bytes)
            continue
        for frame in raccoon_sse.frame_objects(raw_bytes):
            yield frame


def translate_stream(frames, model="", message_id="msg_raccoon", hold=None,
                     continue_index=None):
    """OpenAI SSE 帧 → Anthropic 事件流（bytes 生成器，保证以 message_stop 收尾）。

    - `:` 开头的保活注释帧原样 yield，不翻译。
    - `hold`：给一个 dict 时，收尾的 `message_delta` / `message_stop` 扣在
      `hold["tail"]` 里不 yield，并把下一个块序号写进 `hold["next_index"]`。
      网关据此先判定「正文空 + finish=length」再决定是否抬额度重试，避免像
      OpenAI 面那样把终止帧先发给客户端。
    - `continue_index`：非 None 表示这段消息已经开过（不再发 `message_start`），
      块序号从这里接着排——抬额度重试要接在同一段消息后面，不能出现第二个
      `message_start`。
    """
    started = continue_index is not None
    open_index = -1
    open_kind = ""
    tool_slots = {}
    next_index = int(continue_index or 0)
    stop_reason = ""
    usage = {"input_tokens": 0, "output_tokens": 0}
    pending_finish = ""

    def close_block():
        nonlocal open_index, open_kind
        if open_index >= 0:
            yield _sse("content_block_stop", {"type": "content_block_stop",
                                              "index": open_index})
            open_index = -1
            open_kind = ""

    for item in _iter_frames(frames):
        if isinstance(item, (bytes, bytearray)):
            yield bytes(item)  # 保活注释帧：原样透传
            continue
        frame = item
        if isinstance(frame.get("error"), dict):
            err = frame["error"]
            for _ in close_block():
                yield _
            yield _sse("error", {"type": "error", "error": {
                "type": str(err.get("type") or "api_error"),
                "message": str(err.get("message") or "上游错误")}})
            yield _sse("message_stop", {"type": "message_stop"})
            return
        if not started:
            started = True
            yield _sse("message_start", {
                "type": "message_start",
                "message": {
                    "id": message_id, "type": "message", "role": "assistant",
                    "model": model, "content": [],
                    "stop_reason": None, "stop_sequence": None,
                    "usage": {"input_tokens": 0, "output_tokens": 0},
                },
            })
        frame_usage = frame.get("usage")
        if isinstance(frame_usage, dict):
            usage["input_tokens"] = int(frame_usage.get("prompt_tokens")
                                        or usage["input_tokens"])
            usage["output_tokens"] = int(frame_usage.get("completion_tokens")
                                         or usage["output_tokens"])
        choice, delta = raccoon_sse.choice_delta(frame)
        if choice.get("finish_reason"):
            pending_finish = str(choice["finish_reason"])
        if not delta:
            continue

        reasoning = delta.get("reasoning_content") or delta.get("reasoning")
        if isinstance(reasoning, str) and reasoning:
            if open_kind != "thinking":
                for _ in close_block():
                    yield _
                open_index = next_index
                next_index += 1
                open_kind = "thinking"
                yield _sse("content_block_start", {
                    "type": "content_block_start", "index": open_index,
                    "content_block": {"type": "thinking", "thinking": ""}})
            yield _sse("content_block_delta", {
                "type": "content_block_delta", "index": open_index,
                "delta": {"type": "thinking_delta", "thinking": reasoning}})

        content = delta.get("content")
        if isinstance(content, str) and content:
            if open_kind != "text":
                for _ in close_block():
                    yield _
                open_index = next_index
                next_index += 1
                open_kind = "text"
                yield _sse("content_block_start", {
                    "type": "content_block_start", "index": open_index,
                    "content_block": {"type": "text", "text": ""}})
            yield _sse("content_block_delta", {
                "type": "content_block_delta", "index": open_index,
                "delta": {"type": "text_delta", "text": content}})

        calls = delta.get("tool_calls")
        if isinstance(calls, list):
            for call in calls:
                if not isinstance(call, dict):
                    continue
                key = int(call.get("index") or 0)
                fn = call.get("function") if isinstance(call.get("function"), dict) else {}
                slot = tool_slots.get(key)
                if slot is None:
                    for _ in close_block():
                        yield _
                    slot_index = next_index
                    next_index += 1
                    slot = {"index": slot_index,
                            "id": str(call.get("id") or "toolu_%d" % key),
                            "name": str(fn.get("name") or "")}
                    tool_slots[key] = slot
                    open_index = slot_index
                    open_kind = "tool_use"
                    yield _sse("content_block_start", {
                        "type": "content_block_start", "index": slot_index,
                        "content_block": {
                            "type": "tool_use",
                            "id": slot["id"],
                            "name": slot["name"],
                            "input": {}}})
                elif open_index != slot["index"] or open_kind != "tool_use":
                    # 上游把同一个 tool_call 的 arguments 拆成多帧（或与别的块交错）：
                    # 规范要求每个 delta 之前必须先有 content_block_start，否则
                    # Claude Code/SDK 会丢掉后半段参数，工具入参 JSON 残缺。
                    # 只在当前打开的不是同一个 slot 时才 close，并补一个同构的 start。
                    for _ in close_block():
                        yield _
                    open_index = slot["index"]
                    open_kind = "tool_use"
                    yield _sse("content_block_start", {
                        "type": "content_block_start", "index": slot["index"],
                        "content_block": {
                            "type": "tool_use",
                            "id": slot["id"],
                            "name": slot["name"],
                            "input": {}}})
                args = fn.get("arguments")
                if isinstance(args, str) and args:
                    yield _sse("content_block_delta", {
                        "type": "content_block_delta", "index": open_index,
                        "delta": {"type": "input_json_delta", "partial_json": args}})

    for _ in close_block():
        yield _
    if not started:
        yield _sse("message_start", {
            "type": "message_start",
            "message": {"id": message_id, "type": "message", "role": "assistant",
                        "model": model, "content": [], "stop_reason": None,
                        "stop_sequence": None,
                        "usage": {"input_tokens": 0, "output_tokens": 0}}})
    stop_reason = _STOP_REASONS.get(pending_finish or "stop", "end_turn")
    # 已打开过 tool_use 块却收到 finish_reason=stop（niyou b6318da）：改成 tool_use。
    if stop_reason == "end_turn" and tool_slots:
        stop_reason = "tool_use"
    tail = [_sse("message_delta", {
        "type": "message_delta",
        "delta": {"stop_reason": stop_reason, "stop_sequence": None},
        "usage": {"output_tokens": usage["output_tokens"]}}),
        _sse("message_stop", {"type": "message_stop"})]
    if hold is not None:
        # 终止帧先扣住：网关可能还要抬额度重试，message_stop 不能提前下发
        hold["tail"] = tail
        hold["next_index"] = next_index
        return
    for event in tail:
        yield event

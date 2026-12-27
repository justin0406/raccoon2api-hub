# -*- coding: utf-8 -*-
"""伪压缩幻觉守卫：检测并硬剥离「非压缩请求下模型自发吐出的压缩摘要块」。

背景：客户端（Claude Code / DSH 等）在多轮长会话里会发「上下文压缩」请求，模型
按 `<analysis>…</analysis><summary>…</summary>` 或 Markdown 模板作答。实测存在
**非压缩请求**里模型自发吐出同类块（少样本自激），一旦漏给客户端，后续轮次会把
它当历史样本继续复读，越滚越糟。

判定口径参考 ShourGG/xhx-manager v1.2.14（`XHX_COMPACT_HALLUCINATION_GUARD`），
本模块按本地「帧级流式透传」模型重写，不做重抽（重抽需要重开上游，属可选增强）。

约定：
- 纯标准库，且**不 import raccoon_client**（由调用方决定是否启用，避免循环依赖）。
- 响应侧：`GuardedStream` 只在正文开头「可能还是 `<analysis>` / `<thinking>`」
  时缓冲，其余情况零延迟透传；命中幻觉时硬剥离并把 `<analysis>` 草稿归位到
  `reasoning_content`，绝不把成功请求转成错误。
- 请求侧：`sanitize_history()` 剥离历史 assistant 里的伪压缩块，斩断多轮自激；
  干净会话 0 字节改动。
"""

import json
import re
import time

#: 缓冲上限：超过就原样放行，绝不无限占内存。
MAX_BUFFER_BYTES = 512 * 1024

_ANALYSIS_TAG = "<analysis>"
_THINKING_TAG = "<thinking>"

_LEADING_ANALYSIS_OPEN_RE = re.compile(r"^\s*<analysis>", re.I)
_LEADING_ANALYSIS_NL_RE = re.compile(r"^\s*<analysis>\r?\n", re.I)
_CLOSED_ANALYSIS_RE = re.compile(r"^\s*<analysis>([\s\S]*?)</analysis>\s*", re.I)
_LEADING_ANALYSIS_TAG_RE = re.compile(r"^\s*<analysis>\s*", re.I)
_TRAILING_ANALYSIS_CLOSE_RE = re.compile(r"\s*</analysis>\s*$", re.I)
_SUMMARY_BLOCK_RE = re.compile(r"<summary>([\s\S]*?)(?:</summary>\s*|$)", re.I)
_CLOSED_THINKING_RE = re.compile(r"^\s*<thinking>([\s\S]*?)</thinking>\s*", re.I)

#: 压缩摘要模板的常见小标题 / 措辞（命中任一即视为压缩体）。
_COMPACT_MARKERS = (
    "primary request and intent",
    "key technical concepts",
    "chronologically",
    "work through this conversation",
    "work through the conversation",
    "analyze this conversation",
    "analyze the conversation",
    "complete summary",
    "thorough summary",
    "按时间顺序",
    "梳理这段对话",
    "分析这段对话",
)
#: 未闭合 `<analysis>` 时，用「回顾口吻」兜底判定。
_RECAP_HINTS = (
    "用户说",
    "第 1 轮",
    "第1轮",
    "turn 1",
    "当前状态",
    "已完成的工作",
    "conversation",
)


# ---------------------------------------------------------------------------
# 纯函数：判定与剥离
# ---------------------------------------------------------------------------

def hoist_closed_thinking(text):
    """正文以**完整闭合**的 `<thinking>…</thinking>` 开头且内容非空时拆出。

    返回 (thinking, 剩余正文)；不匹配（含未闭合标签）一律返回 None，绝不吞正文。
    """
    if not isinstance(text, str) or not text:
        return None
    m = _CLOSED_THINKING_RE.match(text)
    if not m:
        return None
    thinking = m.group(1).strip()
    if not thinking:
        return None
    return thinking, text[m.end():]


def is_spontaneous_compaction_hallucination(text, reasoning=None):
    """这段 assistant 正文是否是非压缩场景下自发吐出的伪压缩块。"""
    if not isinstance(text, str) or not text:
        return False
    if not _LEADING_ANALYSIS_OPEN_RE.match(text):
        return False
    low = text.lower()
    if "</analysis>" in low and "<summary>" in low:
        return True
    if any(marker in low for marker in _COMPACT_MARKERS):
        return True
    if (reasoning is None or not str(reasoning).strip()) \
            and _LEADING_ANALYSIS_NL_RE.match(text):
        head = low[:400]
        if any(hint in head for hint in _RECAP_HINTS):
            return True
    return False


def strip_compaction_hallucination(text, for_history=False):
    """剥离伪压缩标签，返回 (cleaned_content, extracted_analysis)。"""
    if not isinstance(text, str):
        return "", ""
    m = _CLOSED_ANALYSIS_RE.match(text)
    if m:
        analysis = m.group(1).strip()
        rest = text[m.end():]
        sm = _SUMMARY_BLOCK_RE.search(rest)
        if sm:
            body = sm.group(1).strip()
            if body:
                if for_history:
                    # 历史里只留「当前进展」，丢掉模板头，斩断少样本自激。
                    low = body.lower()
                    cut = low.find("current work:")
                    if cut < 0:
                        cut = low.find("pending tasks:")
                    if cut >= 0:
                        tail = body[cut:].strip()
                        if tail:
                            return tail, analysis
                return body, analysis
        rest = rest.strip()
        if rest:
            return rest, analysis
        if for_history:
            return (analysis[-1200:].lstrip() or "[已完成上一步分析]"), analysis
        return analysis, analysis
    inner = _TRAILING_ANALYSIS_CLOSE_RE.sub(
        "", _LEADING_ANALYSIS_TAG_RE.sub("", text)).strip()
    if for_history:
        return (inner[-1200:].lstrip() or "[已完成上一步分析]"), ""
    return inner, ""


def scrub_message(msg, for_history=True):
    """对单条 assistant 消息做脱毒 / 归位；无改动返回 None。"""
    if not isinstance(msg, dict) or msg.get("role") != "assistant":
        return None
    content = msg.get("content")
    if not isinstance(content, str) or not content:
        return None
    reasoning = msg.get("reasoning_content")
    if not isinstance(reasoning, str) or not reasoning.strip():
        alt = msg.get("reasoning")
        reasoning = alt if isinstance(alt, str) else ""
    if is_spontaneous_compaction_hallucination(content, reasoning):
        cleaned, analysis = strip_compaction_hallucination(
            content, for_history=for_history)
        out = dict(msg)
        out["content"] = cleaned
        if analysis and not reasoning.strip():
            out["reasoning_content"] = analysis
            if "reasoning" in out:
                out["reasoning"] = analysis
        return out
    if not reasoning.strip():
        hoisted = hoist_closed_thinking(content)
        if hoisted:
            thinking, rest = hoisted
            out = dict(msg)
            out["content"] = rest
            out["reasoning_content"] = thinking
            if "reasoning" in out:
                out["reasoning"] = thinking
            return out
    return None


def sanitize_history(messages):
    """请求侧脱毒：历史 assistant 的伪压缩块剥离 + 闭合 `<thinking>` 归位。

    未命中任何规则时原样返回同一个列表对象（干净会话 0 字节改动）。
    """
    if not isinstance(messages, list) or not messages:
        return messages
    out = []
    changed = False
    for msg in messages:
        new_msg = scrub_message(msg, for_history=True)
        if new_msg is not None:
            out.append(new_msg)
            changed = True
        else:
            out.append(msg)
    return out if changed else messages


# ---------------------------------------------------------------------------
# 帧工具
# ---------------------------------------------------------------------------

def _decode_lines(raw):
    """把一帧原始 SSE 拆成 [(原始行, 解析出的 dict 或 None)]。"""
    out = []
    for line in (raw or b"").split(b"\n"):
        stripped = line.strip()
        if not stripped.startswith(b"data:"):
            out.append((line, None))
            continue
        data = stripped[5:].strip()
        if not data or data == b"[DONE]":
            out.append((line, None))
            continue
        try:
            frame = json.loads(data.decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001 - 帧解析必须宽松，绝不抛
            out.append((line, None))
            continue
        out.append((line, frame if isinstance(frame, dict) else None))
    return out


def frame_text(raw):
    """从一帧里取 (content, reasoning)；解析失败一律返回空串。"""
    content = reasoning = ""
    for _line, frame in _decode_lines(raw):
        if frame is None:
            continue
        choices = frame.get("choices")
        if not isinstance(choices, list) or not choices:
            continue
        choice = choices[0] if isinstance(choices[0], dict) else {}
        delta = choice.get("delta")
        if not isinstance(delta, dict):
            continue
        if isinstance(delta.get("content"), str):
            content += delta["content"]
        for key in ("reasoning_content", "reasoning"):
            if isinstance(delta.get(key), str):
                reasoning += delta[key]
    return content, reasoning


def drop_frame_content(raw):
    """去掉帧里的 delta.content，保留推理 / 工具 / finish / usage 等其余内容。"""
    out = []
    changed = False
    for line, frame in _decode_lines(raw):
        if frame is None:
            out.append(line)
            continue
        choices = frame.get("choices")
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            delta = choices[0].get("delta")
            if isinstance(delta, dict) and "content" in delta:
                delta.pop("content", None)
                changed = True
        out.append(("data: " + json.dumps(frame, ensure_ascii=False)).encode("utf-8"))
    if not changed:
        return raw
    return b"\n".join(out)


def _frame_is_terminal(raw):
    """这一帧是否带收尾信息（finish_reason / usage / [DONE]）。"""
    if b"[DONE]" in (raw or b""):
        return True
    for _line, frame in _decode_lines(raw):
        if frame is None:
            continue
        if isinstance(frame.get("usage"), dict):
            return True
        choices = frame.get("choices")
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            if choices[0].get("finish_reason"):
                return True
    return False


def make_delta_frame(template_raw, content=None, reasoning=None):
    """按模板帧的 id/created/model 造一帧只带 delta 的 SSE。"""
    frame = {"id": "chatcmpl-raccoon", "object": "chat.completion.chunk",
             "created": int(time.time()), "model": "",
             "choices": [{"index": 0, "delta": {}, "finish_reason": None}]}
    for _line, parsed in _decode_lines(template_raw or b""):
        if parsed is None:
            continue
        for key in ("id", "object", "created", "model"):
            if parsed.get(key) is not None:
                frame[key] = parsed[key]
        break
    delta = {}
    if reasoning:
        delta["reasoning_content"] = reasoning
    if content is not None:
        delta["content"] = content
    frame["choices"][0]["delta"] = delta
    return ("data: " + json.dumps(frame, ensure_ascii=False) + "\n\n").encode("utf-8")


def prefix_state(text):
    """正文开头处于哪种状态：ambiguous / analysis / thinking / none。"""
    lead = (text or "").lstrip().lower()
    if not lead:
        return "ambiguous"
    head = lead[:10]
    if head.startswith(_ANALYSIS_TAG):
        return "analysis"
    if head.startswith(_THINKING_TAG):
        return "thinking"
    if _ANALYSIS_TAG.startswith(head) or _THINKING_TAG.startswith(head):
        return "ambiguous"
    return "none"


# ---------------------------------------------------------------------------
# 响应侧：帧级守卫
# ---------------------------------------------------------------------------

class GuardedStream(object):
    """包一层上游帧迭代器：只在正文开头可疑时缓冲，其余零延迟透传。

    - 正文不以 `<analysis>` / `<thinking>` 开头 → 攒够判断就整体放行。
    - 以闭合 `<thinking>` 开头且上游没给推理字段 → 归位到 reasoning_content。
    - 以 `<analysis>` 开头且判定为伪压缩幻觉 → 硬剥离，草稿归位推理字段。
    - 缓冲超过上限 → 原样放行（绝不吞内容）。
    """

    def __init__(self, inner, max_buffer=MAX_BUFFER_BYTES):
        self._inner = inner
        self._max_buffer = int(max_buffer)
        self._buf = []
        self._text = ""
        self._reasoning = ""
        self._buffered = 0
        self._state = "idle"
        # 正文前缀判定一次即固定（analysis/thinking 不会因继续追加而改变）；
        # 否则每帧都要对整段增长中的 _text 做 lstrip().lower()，O(n²)。
        self._prefix = "ambiguous"
        # <thinking> 是否已出现过闭合标签：没闭合前 hoist_closed_thinking 必然返回 None，
        # 不必每帧拿正则去扫整段缓冲（长思考流同样是 O(n²)）。
        self._thinking_closed = False
        self._tail = ""

    # 透传属性（如 auto_retry）与上下文管理协议
    def __getattr__(self, name):
        return getattr(self._inner, name)

    def __enter__(self):
        enter = getattr(self._inner, "__enter__", None)
        if enter is not None:
            enter()
        return self

    def __exit__(self, exc_type, exc, tb):
        exit_ = getattr(self._inner, "__exit__", None)
        if exit_ is not None:
            return exit_(exc_type, exc, tb)
        close = getattr(self._inner, "close", None)
        if close is not None:
            close()
        return False

    def _flush_asis(self):
        frames, self._buf = self._buf, []
        self._buffered = 0
        return frames

    def _flush_rewritten(self, content=None, reasoning=None):
        """丢掉缓冲帧里的正文，按需补一帧推理 + 一帧正文。

        补的帧插在第一帧「收尾帧」（finish_reason / usage / [DONE]）之前，
        保证流式客户端先看到正文再看到结束标记。
        """
        frames, self._buf = self._buf, []
        self._buffered = 0
        dropped = [drop_frame_content(raw) for raw in frames]
        template = frames[0] if frames else b""
        synth = []
        if reasoning:
            synth.append(make_delta_frame(template, reasoning=reasoning))
        if content:
            synth.append(make_delta_frame(template, content=content))
        cut = len(frames)
        for idx, raw in enumerate(frames):
            if _frame_is_terminal(raw):
                cut = idx
                break
        return dropped[:cut] + synth + dropped[cut:]

    def _decide(self):
        """缓冲期结束（流结束）时的判定：返回要吐的帧列表。"""
        text, reasoning = self._text, self._reasoning
        if not reasoning.strip():
            hoisted = hoist_closed_thinking(text)
            if hoisted:
                thinking, rest = hoisted
                return self._flush_rewritten(content=rest, reasoning=thinking)
        if is_spontaneous_compaction_hallucination(text, reasoning):
            cleaned, analysis = strip_compaction_hallucination(text)
            return self._flush_rewritten(
                content=cleaned,
                reasoning=analysis if (analysis and not reasoning.strip()) else None)
        return self._flush_asis()

    def __iter__(self):
        for raw in self._inner:
            if self._state == "passthrough":
                yield raw
                continue
            if self._state == "buffering" and isinstance(raw, (bytes, bytearray)) \
                    and raw.startswith(b":"):
                # 保活注释帧不能扣在缓冲期里：深度思考时客户端会几十秒零字节，
                # 中间层按空闲断连（P0-3 已在翻译层透传，这里补守卫层）
                yield raw
                continue
            content, reasoning = frame_text(raw)
            if self._state == "idle":
                if reasoning:
                    # 正文出现前的推理帧照样记账：决定是否归位时要按「上游给过推理」算
                    self._reasoning += reasoning
                if not content:
                    # 推理 / 工具 / usage / 收尾帧先放行，不拖首帧
                    yield raw
                    continue
                self._state = "buffering"
            self._buf.append(raw)
            self._buffered += len(raw or b"")
            if content:
                self._text += content
                self._tail = (self._tail + content.lower())[-16:]
            if reasoning:
                self._reasoning += reasoning
            if self._buffered > self._max_buffer:
                for out in self._flush_asis():
                    yield out
                self._state = "passthrough"
                continue
            if self._prefix == "ambiguous":
                self._prefix = prefix_state(self._text)
            state = self._prefix
            if state == "none":
                for out in self._flush_asis():
                    yield out
                self._state = "passthrough"
            elif state == "thinking" and not self._reasoning.strip():
                if ("</thinking>" in self._tail) and not self._thinking_closed:
                    self._thinking_closed = True
                    hoisted = hoist_closed_thinking(self._text)
                    if hoisted:
                        thinking, rest = hoisted
                        for out in self._flush_rewritten(content=rest, reasoning=thinking):
                            yield out
                        self._state = "passthrough"
        if self._state == "buffering":
            for out in self._decide():
                yield out
            self._state = "passthrough"

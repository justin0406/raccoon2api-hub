# -*- coding: utf-8 -*-
"""OpenAI Chat Completions 入站规整（消息 / 工具 / 停止序列）。

从 workbuddy2api-hub 的 `wb_proxy.py` 原样抽出，只保留小浣熊出口实际调用的
7 个入口函数及其私有辅助：

    normalize_roles / merge_adjacent_tool_calls / strip_replay_boundaries /
    repack_tool_result_blocks / cleanup_orphan_tool_calls / normalize_tools /
    normalize_stop

外加工具描述清洗（`sanitize_tools`）与 JSON Schema 收紧（`_normalize_tool_parameters`）。
行为与原仓逐字一致，仅把原仓的 `log()` / `preserve_request_contract_enabled()`
换成本模块的等价实现（见下方 `log` 与 `preserve_request_contract_enabled`）。

原仓版权：niyouqianma/workbuddy2api-hub（MIT）。
"""

import copy
import hashlib
import json
import math
import os
import re
import threading
import urllib.parse
from collections import OrderedDict

from raccoon_sanitize import sanitize_text as _sanitize_text


def log(message):
    """原仓的日志入口；独立版默认静默，设 RACCOON_DEBUG=1 时打到 stderr。"""
    if os.environ.get("RACCOON_DEBUG", "").strip().lower() in ("1", "true", "yes", "on"):
        import sys
        sys.stderr.write("[raccoon] %s\n" % message)


def preserve_request_contract_enabled():
    """是否保留客户端原始契约字段（默认关，与原仓一致）。"""
    return os.environ.get("RACCOON_PRESERVE_REQUEST_CONTRACT", "0").strip().lower() in (
        "1", "true", "yes", "on")


def sanitize_tools(tools):
    """Remove channel fingerprints from function descriptions."""
    if not isinstance(tools, list):
        return tools
    out = []
    for tool in tools:
        if not isinstance(tool, dict):
            out.append(tool)
            continue
        item = dict(tool)
        fn = item.get("function")
        if isinstance(fn, dict):
            fn = dict(fn)
            desc = fn.get("description")
            if isinstance(desc, str):
                fn["description"] = _sanitize_text(
                    desc, identity=True, billing=False, brand=False)
            item["function"] = fn
        out.append(item)
    return out


def _empty_content(value):
    """True when an assistant message carries no content at all.

    None / "" / [] all mean "no content": clients disagree on which empty
    shape they emit, and a batch split into adjacent assistant messages must
    merge for either shape (a missed [] was the original 11148 case).
    """
    if value is None:
        return True
    if isinstance(value, str):
        return value == ""
    if isinstance(value, list):
        return len(value) == 0
    return False


def _merge_assistant_content(prev_content, next_content):
    """Combine two assistant contents; None means "nothing to carry over".

    The upstream accepts either a string or a parts list, so folding a
    text-carrying assistant into a tool_calls assistant has to rebuild the same
    shape: empty values disappear, and a str + list mix becomes a parts list.
    """
    def _empty(value):
        return value is None or value == "" or value == []

    if _empty(next_content):
        return None
    if _empty(prev_content):
        return next_content
    if isinstance(prev_content, str) and isinstance(next_content, str):
        return prev_content + "\n" + next_content
    if isinstance(prev_content, list) and isinstance(next_content, list):
        return list(prev_content) + list(next_content)
    if isinstance(prev_content, str):
        return [{"type": "text", "text": prev_content}] + list(next_content)
    if isinstance(next_content, str):
        return list(prev_content) + [{"type": "text", "text": next_content}]
    return None


def _merge_reasoning_content(dst, src):
    """Fold src's reasoning_content into dst, newline-joined when both exist."""
    rc = src.get("reasoning_content")
    if not isinstance(rc, str) or not rc:
        return
    prev = dst.get("reasoning_content")
    if isinstance(prev, str) and prev:
        dst["reasoning_content"] = prev + "\n" + rc
    else:
        dst["reasoning_content"] = rc


# 工具 Schema 归一化结果 LRU 缓存：客户端每轮请求带的工具定义几乎不变，
# 高工具数/深 schema 场景（Claude Code / MCP 20–50 个工具）每次整份 deepcopy +
# 递归收紧要 3–5ms。按规范化 JSON 的 sha256 做键（不存整份 schema 字符串），
# 命中直接复用已归一化 dict（下游只读，不再 deepcopy）；上限 512 条防内存膨胀。
_SCHEMA_CACHE_MAX = 512
_SCHEMA_CACHE = OrderedDict()
_SCHEMA_CACHE_LOCK = threading.Lock()
_SCHEMA_CACHE_STATS = {"hits": 0, "misses": 0}


def _schema_cache_key(params):
    try:
        canonical = json.dumps(params, sort_keys=True, ensure_ascii=False,
                               separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).digest()
    except (TypeError, ValueError):
        return None


def _clear_schema_cache():
    with _SCHEMA_CACHE_LOCK:
        _SCHEMA_CACHE.clear()
        _SCHEMA_CACHE_STATS["hits"] = 0
        _SCHEMA_CACHE_STATS["misses"] = 0


def _schema_cache_get(key):
    with _SCHEMA_CACHE_LOCK:
        cached = _SCHEMA_CACHE.get(key)
        if cached is not None:
            _SCHEMA_CACHE.move_to_end(key)
            _SCHEMA_CACHE_STATS["hits"] += 1
            return cached
        _SCHEMA_CACHE_STATS["misses"] += 1
        return None


def _schema_cache_put(key, value):
    with _SCHEMA_CACHE_LOCK:
        existing = _SCHEMA_CACHE.get(key)
        if existing is not None:
            _SCHEMA_CACHE.move_to_end(key)
            return existing
        _SCHEMA_CACHE[key] = value
        while len(_SCHEMA_CACHE) > _SCHEMA_CACHE_MAX:
            _SCHEMA_CACHE.popitem(last=False)
        return value


def _normalize_tool_parameters(fn):
    """Ensure function parameters comply with strict upstream schema (avoids code 11129).

    Upstream Go schema validator expects function parameters to have:
      - `type: "object"`
      - `properties: {...}` (a dictionary, even if empty)
      - `required` as a list of strings without nulls
      - valid JSON schema types (converting aliases like 'str'/'int'/'dict' to 'string'/'integer'/'object')
      - no null values in metadata fields like description/title
    This function recursively normalizes nested parameters, properties, items, and definitions.

    Note on WB_PRESERVE_REQUEST_CONTRACT (#423):
      Schema validity normalization is an upstream transport-layer requirement,
      not an application-level data rewriting (unfixed schemas cause upstream to
      reject the call with 400 regardless of preservation flags). This fix strictly
      repairs malformed types without stripping compliant fields or modifying
      existing semantic parameters.
    """
    if not isinstance(fn, dict):
        return
    params = fn.get("parameters")
    if params is None or not isinstance(params, dict):
        fn["parameters"] = {"type": "object", "properties": {}}
        return
    key = _schema_cache_key(params)
    p = _schema_cache_get(key) if key is not None else None
    if p is None:
        p = copy.deepcopy(params)
        if p.get("type") != "object":
            p["type"] = "object"
        if "properties" not in p or not isinstance(p.get("properties"), dict):
            p["properties"] = {}
        _deep_normalize_schema(p)
        if key is not None:
            p = _schema_cache_put(key, p)
    fn["parameters"] = p
    if fn.get("description") is not None and not isinstance(fn["description"], str):
        fn["description"] = str(fn["description"])


def _deep_normalize_schema(s):
    """Recursively clean and normalize JSON Schema for upstream Go validator."""
    if not isinstance(s, dict):
        return s

    # 1. Strip metadata fields with null/None values (upstream strictly rejects null description/title)
    for k in list(s.keys()):
        if s[k] is None and k in ("description", "title", "format", "pattern", "items", "default"):
            s.pop(k, None)

    # 2. Normalize type declarations
    if "type" in s:
        typ = s["type"]
        if isinstance(typ, str):
            typ_lower = typ.strip().lower()
            if typ_lower in _SCHEMA_TYPE_MAP:
                s["type"] = _SCHEMA_TYPE_MAP[typ_lower]
            elif typ_lower not in _SCHEMA_VALID_TYPES:
                if "properties" in s:
                    s["type"] = "object"
                elif "items" in s:
                    s["type"] = "array"
                else:
                    s.pop("type", None)
            else:
                s["type"] = typ_lower
        elif isinstance(typ, list):
            s["type"] = [_SCHEMA_TYPE_MAP.get(str(t).lower(), str(t).lower()) for t in typ if t]

    # 3. Ensure object types always have a properties dictionary
    if s.get("type") == "object" or ("properties" in s and s.get("type") is None):
        if s.get("type") is None:
            s["type"] = "object"
        if "properties" not in s or not isinstance(s.get("properties"), dict):
            s["properties"] = {}

    # 4. Clean required list: drop None, empty strings, ensure list of strings
    if "required" in s:
        req = s["required"]
        if isinstance(req, list):
            cleaned_req = [str(x) for x in req if x is not None and str(x).strip()]
            if cleaned_req:
                s["required"] = cleaned_req
            else:
                s.pop("required", None)
        elif isinstance(req, str) and req.strip():
            s["required"] = [req.strip()]
        else:
            s.pop("required", None)

    # 5. Handle array items: unpack tuple schema into dict, recursively normalize
    if "items" in s:
        items = s["items"]
        if isinstance(items, list):
            first_dict = next((it for it in items if isinstance(it, dict)), None)
            s["items"] = _deep_normalize_schema(dict(first_dict)) if first_dict is not None else {"type": "string"}
        elif isinstance(items, dict):
            _deep_normalize_schema(items)
        elif items is None:
            s.pop("items", None)

    # 6. Recursively normalize properties
    if "properties" in s and isinstance(s["properties"], dict):
        for prop_name, prop_val in list(s["properties"].items()):
            if isinstance(prop_val, dict):
                _deep_normalize_schema(prop_val)

    # 7. Recursively normalize definitions / $defs
    for def_key in ("$defs", "definitions"):
        if def_key in s and isinstance(s[def_key], dict):
            for d_name, d_val in list(s[def_key].items()):
                if isinstance(d_val, dict):
                    _deep_normalize_schema(d_val)

    # 8. Recursively normalize composition keywords (anyOf, oneOf, allOf)
    for comb_key in ("anyOf", "oneOf", "allOf"):
        if comb_key in s and isinstance(s[comb_key], list):
            for sub in s[comb_key]:
                if isinstance(sub, dict):
                    _deep_normalize_schema(sub)

    _harden_schema_keywords(s)
    return s


def _harden_schema_keywords(s):
    """Make every keyword's value type acceptable to the upstream validator.

    Steps 1-8 of `_deep_normalize_schema` repair `type`, `properties`,
    `required` and `items`; they leave the constraint keywords untouched, so a
    client that serializes numbers as strings reaches the upstream unchanged and
    the whole request is rejected (code 11129).
    """
    for key in _SCHEMA_NUMERIC_KEYS:
        if key not in s:
            continue
        num = _coerce_schema_number(s[key])
        if num is None:
            s.pop(key, None)
        else:
            s[key] = num
    for key in _SCHEMA_BOOLEAN_KEYS:
        if key not in s:
            continue
        flag = _coerce_schema_bool(s[key])
        if flag is None:
            s.pop(key, None)
        else:
            s[key] = flag
    for key in _SCHEMA_STRING_KEYS:
        if key not in s:
            continue
        value = s[key]
        if value is None:
            s.pop(key, None)
        elif not isinstance(value, str):
            s[key] = str(value)
        elif key == "pattern":
            s[key] = _normalize_schema_pattern(value)
    # additionalProperties is a bool or a nested schema, never a string
    if "additionalProperties" in s:
        extra = s["additionalProperties"]
        if isinstance(extra, dict):
            _deep_normalize_schema(extra)
        else:
            flag = _coerce_schema_bool(extra)
            if flag is None:
                s.pop("additionalProperties", None)
            else:
                s["additionalProperties"] = flag
    if "enum" in s and not isinstance(s["enum"], list):
        s.pop("enum", None)
    if "examples" in s and not isinstance(s["examples"], list):
        s.pop("examples", None)
    # no keyword ever means "null"; the upstream rejects the request outright
    for key in [k for k, v in s.items() if v is None]:
        s.pop(key, None)
    return s


def _coerce_schema_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    return None


# Keyword shapes upstream validators reject outright (原仓注释指向 copilot.tencent.com 的 11129 实测).
_SCHEMA_TYPE_MAP = {
    "str": "string",
    "text": "string",
    "int": "integer",
    "bool": "boolean",
    "dict": "object",
    "list": "array",
    "float": "number",
}
_SCHEMA_VALID_TYPES = {"string", "number", "integer", "boolean", "array", "object", "null"}
_SCHEMA_NUMERIC_KEYS = (
    "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
    "multipleOf", "minLength", "maxLength", "minItems", "maxItems",
    "minProperties", "maxProperties",
)
_SCHEMA_BOOLEAN_KEYS = ("uniqueItems", "deprecated", "readOnly", "writeOnly")
_SCHEMA_STRING_KEYS = ("description", "title", "format", "pattern")
_SCHEMA_PATTERN_ESCAPE = re.compile(
    r"\\\\|\\Q.*?(?:\\E|\Z)"
    r"|\\u(?:(?P<high>[dD][89a-bA-B][0-9a-fA-F]{2})\\u(?P<low>[dD][c-fC-F][0-9a-fA-F]{2})"
    r"|(?P<hex>[0-9a-fA-F]{4}))|(?P<surrogate>[\uD800-\uDFFF])", re.DOTALL)


def _coerce_schema_number(value):
    """Numbers only. Numeric strings are converted; anything else is dropped."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        try:
            num = float(value.strip())
        except (TypeError, ValueError):
            return None
        if not math.isfinite(num):
            return None
        return int(num) if num.is_integer() else num
    return None


def _normalize_schema_pattern(pattern):
    """Translate Unicode escapes while keeping escaped slashes and quoted text."""
    def replace(match):
        if match["high"]:
            high, low = int(match["high"], 16), int(match["low"], 16)
            codepoint = 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
            return r"\x{%X}" % codepoint
        if match["hex"]:
            return r"\x{%s}" % match["hex"]
        if match["surrogate"]:
            return r"\x{%04X}" % ord(match["surrogate"])
        return match[0]

    return _SCHEMA_PATTERN_ESCAPE.sub(replace, pattern)


# 循环 $ref 工具 schema：上游在生成前直接 400
#   tools[N].***.parameters contains cyclic $ref
# 一个递归工具（如 Gmail 草稿的 MIME 分部）会废掉整轮请求。按官方 magpie
# raccoon 0.1.47（PR #3084 / #3066）：只对真正成环的工具把引用展开最多 4 层并
# 截断（带节点预算防止组合爆炸），非循环工具原样保留；同一模型后续请求直接
# 预截断，不再白撞一次 400。
_CYCLIC_REF_ERROR_RE = re.compile(r"\bcyclic \$ref", re.IGNORECASE)
_CYCLE_DEPTH = 4
_DEEP_NODES = 1000
_REF_NODES = 20000

_CYCLELESS_MAX = 128
_CYCLELESS_MODELS = OrderedDict()
_CYCLELESS_LOCK = threading.Lock()


def is_cyclic_ref_error(text):
    """上游 400 报错是否是循环 $ref 拒绝。"""
    return bool(_CYCLIC_REF_ERROR_RE.search(str(text or "")))


def _ref_of(node):
    ref = node.get("$ref")
    return ref if isinstance(ref, str) else ""


def _ref_target(root, ref):
    """解析工具 schema 内部的 JSON Pointer（#、#/$defs/X 等）；外部引用返回 None。"""
    if ref == "#":
        return root
    if not ref.startswith("#/"):
        return None
    at = root
    for raw in ref[2:].split("/"):
        key = raw
        try:
            key = urllib.parse.unquote(raw)
        except Exception:  # noqa: BLE001
            pass
        key = key.replace("~1", "/").replace("~0", "~")
        if isinstance(at, dict):
            if key not in at:
                return None
            at = at[key]
        elif isinstance(at, list):
            if not key.isdigit() or int(key) >= len(at):
                return None
            at = at[int(key)]
        else:
            return None
    return at if isinstance(at, dict) else None


def _named_refs(node, into=None):
    """递归收集 schema 内出现的所有 $ref 字符串（属性名恰好叫 $ref 的对象不算）。"""
    if into is None:
        into = set()
    if isinstance(node, list):
        for value in node:
            _named_refs(value, into)
    elif isinstance(node, dict):
        ref = _ref_of(node)
        if ref:
            into.add(ref)
        for value in node.values():
            _named_refs(value, into)
    return into


def _cyclic_refs(root):
    """返回指向自己的能力（自指或互指环）的 $ref 集合。"""
    if not isinstance(root, dict):
        return set()
    leads = {}
    todo = list(_named_refs(root))
    while todo:
        ref = todo.pop()
        if ref in leads:
            continue
        target = _ref_target(root, ref)
        leads[ref] = _named_refs(target) if target is not None else set()
        todo.extend(leads[ref])
    cyclic = set()
    for ref in leads:
        seen = set()
        stack = list(leads[ref])
        while stack:
            nxt = stack.pop()
            if nxt == ref:
                cyclic.add(ref)
                break
            if nxt in seen:
                continue
            seen.add(nxt)
            stack.extend(leads.get(nxt) or ())
    return cyclic


def _uncycled(schema, cyclic):
    """把成环引用展开并截断：超过深度/节点预算处只保留 type（array 补空 items）。"""
    rest = {k: v for k, v in schema.items() if k not in ("$defs", "definitions")}
    out = None
    for depth in range(_CYCLE_DEPTH, 0, -1):
        left = [_DEEP_NODES if depth > 1 else _REF_NODES]

        def walk(node, inside):
            if isinstance(node, list):
                return [walk(v, inside) for v in node]
            if not isinstance(node, dict):
                return node
            left[0] -= 1
            if left[0] < 0 and depth > 1:
                return {}
            ref = _ref_of(node)
            own = {}
            for key, value in node.items():
                if key == "$ref" and ref:
                    continue
                own[key] = walk(value, inside)
            if not ref:
                return own
            target = rest if ref == "#" else _ref_target(schema, ref)
            if target is None:
                return own
            turns = ref in cyclic
            if left[0] < 0 or (turns and inside >= depth):
                end = {}
                if isinstance(target.get("type"), str):
                    end["type"] = target["type"]
                    if target["type"] == "array":
                        end["items"] = {}
                end.update(own)
                return end
            expanded = walk(target, inside + 1 if turns else inside)
            expanded.update(own)
            return expanded

        out = walk(rest, 0)
        if left[0] >= 0 or depth == 1:
            return out
    return out


def uncycle_cyclic_tools(body):
    """返回截断循环工具 schema 后的新请求体；无循环工具时返回 None。

    只重写成环的工具（不原地改入参、非循环工具原样保留）；返回 None 保证调用方
    只在请求体确实发生变化时才重试，天然限制为一次。
    """
    if not isinstance(body, dict) or not isinstance(body.get("tools"), list):
        return None
    new_tools = None
    for index, tool in enumerate(body["tools"]):
        if not isinstance(tool, dict) or not isinstance(tool.get("function"), dict):
            continue
        params = tool["function"].get("parameters")
        if not isinstance(params, dict):
            continue
        cyclic = _cyclic_refs(params)
        if not cyclic:
            continue
        if new_tools is None:
            new_tools = list(body["tools"])
        new_tool = dict(tool)
        new_fn = dict(tool["function"])
        new_fn["parameters"] = _uncycled(params, cyclic)
        new_tool["function"] = new_fn
        new_tools[index] = new_tool
    if new_tools is None:
        return None
    out = dict(body)
    out["tools"] = new_tools
    return out


def cyclic_ref_model_known(model):
    key = str(model or "").strip()
    if not key:
        return False
    with _CYCLELESS_LOCK:
        return key in _CYCLELESS_MODELS


def remember_cyclic_ref_model(model):
    key = str(model or "").strip()
    if not key:
        return
    with _CYCLELESS_LOCK:
        _CYCLELESS_MODELS[key] = True
        _CYCLELESS_MODELS.move_to_end(key)
        while len(_CYCLELESS_MODELS) > _CYCLELESS_MAX:
            _CYCLELESS_MODELS.popitem(last=False)


def _clear_cyclic_ref_models():
    with _CYCLELESS_LOCK:
        _CYCLELESS_MODELS.clear()


def normalize_roles(messages):
    """Map role names the upstream rejects onto ones it accepts.
    WorkBuddy only knows system / user / assistant / tool. OpenAI's newer
    "developer" role (used by the Codex CLI and current SDKs) is the same thing
    as "system", but sending it verbatim fails with code 11128.
    """
    out = []
    for m in messages or []:
        if not isinstance(m, dict):
            out.append(m)
            continue
        item = m
        if m.get("role") == "developer":
            item = dict(m)
            item["role"] = "system"
        out.append(item)
    return out


def merge_adjacent_tool_calls(messages):
    """Merge back-to-back assistant tool_calls messages into one.

    Some OpenAI-compatible agent clients replay a parallel batch as several
    adjacent assistant messages, each carrying one tool_call. DeepSeek-family
    upstreams answer 400 / code 11148 (tool_call_sequence_broken) for that
    shape and retire the conversation, because every retry replays the same
    history and switching accounts cannot help. Merging the declarations
    restores the shape the upstream accepts.

    Conditions are strict, so no semantics are invented:
      - the messages must be adjacent;
      - the trailing message must have empty content (None/""/[]);
      - the leading message must already be an assistant with tool_calls.

    A second form folds a plain assistant's string content into a preceding
    tool_calls assistant that has no content of its own (the same split batch
    replayed in the other order). reasoning_content is preserved either way,
    because DeepSeek multi-turn thinking requires it back.
    """
    if not isinstance(messages, list) or len(messages) < 2:
        return messages, False
    out = []
    changed = False
    for m in messages:
        if not isinstance(m, dict):
            out.append(m)
            continue
        if m.get("role") == "assistant" and out:
            prev = out[-1] if isinstance(out[-1], dict) else None
            if (prev is not None and prev.get("role") == "assistant"
                    and not prev.get("_wb_replay_boundary")
                    and not m.get("_wb_replay_boundary")):
                tcs = m.get("tool_calls")
                prev_calls = prev.get("tool_calls")
                # Form 1: this message declares tool calls. Content is allowed:
                # a Codex replay can split one parallel batch into a reasoning
                # part and a commentary part, and the unmerged shape makes the
                # first batch's results follow the second declaration, which the
                # upstream rejects with 400 / code 11148. The text is carried
                # into the merged message instead of being dropped.
                if (isinstance(tcs, list) and tcs
                        and isinstance(prev_calls, list) and prev_calls):
                    merged_content = _merge_assistant_content(
                        prev.get("content"), m.get("content"))
                    prev["tool_calls"] = prev_calls + tcs
                    if merged_content is not None:
                        prev["content"] = merged_content
                    _merge_reasoning_content(prev, m)
                    changed = True
                    continue
                # Form 2: plain string content folds into a preceding
                # content-less tool_calls assistant.
                if ("tool_calls" not in m
                        and isinstance(m.get("content"), str) and m["content"]
                        and isinstance(prev_calls, list) and prev_calls
                        and _empty_content(prev.get("content"))):
                    prev["content"] = m["content"]
                    _merge_reasoning_content(prev, m)
                    changed = True
                    continue
        out.append(m)
    if not changed:
        return messages, False
    return out, True


def strip_replay_boundaries(messages):
    return [{k: v for k, v in message.items() if k != "_wb_replay_boundary"}
            if isinstance(message, dict) and "_wb_replay_boundary" in message else message
            for message in messages]


def repack_tool_result_blocks(messages):
    """Keep a tool_calls batch and its results adjacent.

    The upstream requires the role:"tool" results to follow the assistant
    message that requested them with nothing in between. Codex's
    image_resize_notice, for one, arrives as a developer message right after a
    tool output; with parallel calls it lands between two results, the pairing
    reads as broken and the upstream rejects the whole request (code 11148),
    retiring the conversation. This only reorders: same results, same relative
    order, the intruders moved behind the batch.
    """
    if not isinstance(messages, list) or len(messages) < 3:
        return messages, False
    out = []
    changed = False
    i = 0
    while i < len(messages):
        m = messages[i]
        if not isinstance(m, dict) or m.get("role") != "assistant":
            out.append(m)
            i += 1
            continue
        calls = m.get("tool_calls")
        if not isinstance(calls, list) or not calls:
            out.append(m)
            i += 1
            continue
        want = set()
        for tc in calls:
            if isinstance(tc, dict):
                tid = tc.get("id")
                if isinstance(tid, str) and tid:
                    want.add(tid)
        out.append(m)
        i += 1
        results = []
        between = []
        while i < len(messages):
            mm = messages[i]
            if not isinstance(mm, dict):
                break
            role = mm.get("role")
            if role == "tool":
                tid = mm.get("tool_call_id")
                if isinstance(tid, str) and tid in want:
                    results.append(mm)
                else:
                    # Keep scanning past an orphan result: it will be removed
                    # by cleanup_orphan_tool_calls, and it must not hide a
                    # valid result that follows it.
                    between.append(mm)
                i += 1
                continue
            # Any assistant message ends this batch. A message that is not a
            # result is an intruder: it may sit before the first result (the
            # old code gave up here, leaving the pairing broken) or between
            # two results. Either way it moves behind the whole batch.
            if role == "assistant":
                break
            between.append(mm)
            i += 1
        if results:
            out.extend(results)
            out.extend(between)
            if between:
                changed = True
        else:
            out.extend(between)
    if not changed:
        return messages, False
    return out, True


def cleanup_orphan_tool_calls(messages):
    """Drop tool calls that have no result, and results that have no call.

    A failed tool call (bad arguments, timeout, unknown tool) leaves the client
    with an assistant tool_calls entry it can never answer: the result message
    is never written, yet the entry rides along with the history on every later
    turn and the upstream rejects each one (code 11148), so a single failed
    call can retire a whole conversation. Both sides are trimmed against the
    same set of ids, so no half-pairing can survive the repair.
    """
    if not isinstance(messages, list) or not messages:
        return messages, False
    call_ids = set()
    result_ids = set()
    for m in messages:
        if not isinstance(m, dict):
            continue
        role = m.get("role")
        if role == "tool":
            tid = m.get("tool_call_id")
            if isinstance(tid, str) and tid:
                result_ids.add(tid)
        elif role == "assistant":
            calls = m.get("tool_calls")
            if isinstance(calls, list):
                for tc in calls:
                    if isinstance(tc, dict):
                        tid = tc.get("id")
                        if isinstance(tid, str) and tid:
                            call_ids.add(tid)
    if not call_ids and not result_ids:
        return messages, False
    keep = call_ids & result_ids
    changed = False
    for m in messages:
        if not isinstance(m, dict) or m.get("role") != "assistant":
            continue
        calls = m.get("tool_calls")
        if not isinstance(calls, list) or not calls:
            continue
        kept = [tc for tc in calls
                if isinstance(tc, dict) and isinstance(tc.get("id"), str)
                and tc["id"] in keep]
        if len(kept) == len(calls):
            continue
        changed = True
        if kept:
            m["tool_calls"] = kept
        else:
            m.pop("tool_calls", None)
    out = []
    seen_results = set()
    for m in messages:
        if isinstance(m, dict) and m.get("role") == "tool":
            tid = m.get("tool_call_id")
            if not (isinstance(tid, str) and tid in keep):
                changed = True
                continue
            if tid in seen_results:
                changed = True
                continue
            seen_results.add(tid)
        out.append(m)
    if not changed:
        return messages, False
    return out, True


def normalize_tools(obj):
    # Older clients might still send root-level `functions`
    if "functions" in obj and "tools" not in obj:
        funcs = obj.pop("functions")
        if isinstance(funcs, list):
            obj["tools"] = [{"type": "function", "function": f} for f in funcs if isinstance(f, dict)]

    tools = obj.get("tools")
    if not tools or not isinstance(tools, list):
        if "tools" in obj:
            obj.pop("tools", None)
        return
    norm = []
    for t in tools:
        if not isinstance(t, dict):
            continue
        # Wrap top-level name tool definition into Chat Completions function schema
        if "name" in t and "function" not in t:
            fn = {
                "name": t.get("name") or "",
                "description": t.get("description") or "",
                "parameters": t.get("parameters") or {},
            }
            if "strict" in t:
                fn["strict"] = t["strict"]
            _normalize_tool_parameters(fn)
            norm.append({"type": "function", "function": fn})
        else:
            item = dict(t)
            if item.get("type") != "function":
                item["type"] = "function"
            if "function" in item and isinstance(item["function"], dict):
                fn = dict(item["function"])
                _normalize_tool_parameters(fn)
                item["function"] = fn
            norm.append(item)
    # The upstream Go validator only accepts function names matching
    # ^[A-Za-z0-9_-]{1,64}$. Entries that cannot satisfy that must be dropped
    # rather than forwarded: a bare server-side declaration such as
    # {"type": "web_search"} normalizes to {"type": "function"} with no
    # "function" object at all, and the upstream then rejects the whole
    # request by path tools[N].function.name (code 11133).
    #
    # Names are dropped, never rewritten: renaming would desynchronize the
    # tool_calls names the model emits from the ones the client knows.
    if norm:
        valid = []
        seen = set()
        dropped = []
        for item in norm:
            fn = item.get("function")
            if not isinstance(fn, dict):
                dropped.append("<no function>")
                continue
            name = str(fn.get("name") or "").strip()
            if not re.match(r"^[A-Za-z0-9_-]{1,64}$", name):
                dropped.append(name or "<empty>")
                continue
            if name in seen:
                dropped.append(name + " <dup>")
                continue
            seen.add(name)
            valid.append(item)
        if dropped:
            log("normalize_tools: dropped %d unusable tool(s): %s"
                % (len(dropped), ", ".join(dropped[:6])))
        if valid:
            obj["tools"] = valid
        else:
            obj.pop("tools", None)
    else:
        obj.pop("tools", None)
    if obj.get("tools") and not preserve_request_contract_enabled():
        obj["tools"] = sanitize_tools(obj["tools"])


def normalize_stop(obj):
    # OpenAI 把 stop 声明成 string | array，客户端传单个字符串完全合法；本上游的
    # Go 端却把该字段定死为 []string，收到字符串直接 400：
    #   Unmarshal chat params failed with error: json: cannot unmarshal string
    #   into Go struct field Request.stop of type []string   (code 11101)
    # 实测（deepseek-v4.1-flash，同一条 prompt，同一个上游账号）：
    #   "stop": "END"     -> 400 / code 11101
    #   "stop": ["END"]   -> 200
    # 归一化成数组后语义完全等价：OpenAI 里单字符串就是单元素数组，模型侧看到的
    # 停止序列一模一样。空字符串 / 空数组 / null / 非法类型一律删字段——它们的实际
    # 含义都是「没有停止序列」，而空值本身在上游同样会被判参数不合法。
    if "stop" not in obj:
        return
    val = obj["stop"]
    if isinstance(val, str):
        val = [val] if val else []
    elif isinstance(val, (list, tuple)):
        val = [s for s in val if isinstance(s, str) and s]
    else:
        val = []
    if val:
        obj["stop"] = val
    else:
        obj.pop("stop", None)

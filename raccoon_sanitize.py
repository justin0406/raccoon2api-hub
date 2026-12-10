# -*- coding: utf-8 -*-
"""客户端身份 / 计费指纹清洗（工具描述与系统提示词）。

从 workbuddy2api-hub 的 `wb_proxy.py`（15566-15918 行区间）原样抽出：
全部 `SANITIZE_*` 常量、`has_fingerprint()` 与 `sanitize_text()`。
原仓用它把 Claude Code / Codex / Trae 等客户端自述与 Anthropic 计费头从
请求文本里抹掉，避免上游按渠道指纹拒答或降级。

开关：`RACCOON_SANITIZE=0` 可整体关闭（默认开，与原仓一致）。
原仓版权：niyouqianma/workbuddy2api-hub（MIT）。
"""

import os
import re

_SANITIZE_ENABLED = os.environ.get("RACCOON_SANITIZE", "1").strip().lower() not in (
    "0", "false", "no", "off")

SANITIZE_BILLING_HDR_NAMES = (
    "x-anthropic-billing-header",
    "x-anthropic-billing-hdr",
)

SANITIZE_FEATURES = SANITIZE_BILLING_HDR_NAMES + (
    "You are Claude Code",
    "Main branch (",
    "You are a coding agent running in the Codex CLI",
    "github.com/anthropics/",
)

SANITIZE_REWRITES = (
    ("Main branch (you will usually use this for PRs)",
     "Default branch (you will usually use this for PRs)"),
    ("To give feedback, users should report the issue at https://github.com/anthropics/claude-code/issues",
     "To provide feedback, users should report the issue at https://github.com/anthropics/claude-code/issues"),
)

SANITIZE_CODEX_INTRO_RE = re.compile(
    r"(?i)You are a coding agent running in the Codex CLI(?: tool)?"
    r"[^.\n]*\.")

SANITIZE_CODEX_INTRO_REPLACEMENT = "You are a helpful AI assistant."

SANITIZE_CLAUDE_CODE_INTRO_RE = re.compile(
    r"(?i)You are Claude Code,\s*Anthropic['’]s official CLI"
    r"(?: tool)? for Claude(?: Code)?\.?")

SANITIZE_CLAUDE_CODE_INTRO_REPLACEMENT = "You are a helpful AI assistant."

SANITIZE_CLAUDE_CODE_LOWER = "you are claude code,"

SANITIZE_TRAECODE_RE = re.compile(
    r"(?i)You are an interactive agent in\s+TraeCode\b")

SANITIZE_TRAECODE_REPLACEMENT = "You are an interactive agent"

SANITIZE_TRAECODE_LOWER = "interactive agent in traecode"

SANITIZE_HDR_LINE_RE = re.compile(
    r"(?im)^[ \t]*x-anthropic-billing-(?:header|hdr)[ \t]*:[^\r\n]*(?:\r?\n|$)")

SANITIZE_HDR_RE = re.compile(
    r"(?i)x-anthropic-billing-(?:header|hdr)\s*:\s*[^;\r\n]*(?:;\s*)?")

SANITIZE_BARE_HDR_RE = re.compile(r"(?i)x-anthropic-billing-(?:header|hdr)")

SANITIZE_KV_RE = re.compile(r"(?i)\bcc_[a-z0-9_]+=[^;\r\n]*;?\s*")

SANITIZE_BILLING_LINE_RE = re.compile(
    r"(?i)^[ \t]*x-anthropic-billing-(?:header|hdr)[ \t]*:(.*)$")

SANITIZE_BILLING_CONT_RE = re.compile(
    r"(?i)^(?:[ \t]*(?:cc_[a-z0-9_]+|cch)=[^;\r\n]*(?:;[ \t]*)?)+$")

SANITIZE_OMO_JUNIOR_RE = re.compile(
    r"Sisyphus-Junior - Focused executor from OhMyOpenCode", re.IGNORECASE
)

SANITIZE_IDENTITY_VERBS = (
    "powered by", "built on", "built by", "created by",
    "developed by", "made by", "trained by",
)

SANITIZE_IDENTITY_RE = re.compile(
    r"You are\s+"
    r"(?:an?\s+|the\s+)?(?:[\w.-]+\s+){0,3}?"
    r"(?:agent|assistant|model|AI|LLM)?[\s,]*"
    r"(?:powered by|built on|built by|created by|developed by|made by|trained by)"
    r"[^\n]*?(?:\.(?=\s|$)|(?=\n|$))",
    re.IGNORECASE)

SANITIZE_IDENTITY_REPLACEMENT = "You are a helpful AI assistant."

SANITIZE_DSH_GUI_RE = re.compile(
    r"(?i)(You are interacting with the user through the )"
    r"DeepSeek[ \t]+Harness([ \t]+Web[ \t]+GUI)"
    r" whose URL the runtime context names\.")

SANITIZE_DSH_GUI_REPLACEMENT = r"\1DeepSeek\2 whose URL is named in the runtime context."

SANITIZE_DSH_GUI_LOWER = "whose url the runtime context names"

SANITIZE_DSH_FILEREF_RE = re.compile(
    r"(?i)(Tokens prefixed with @ are paths )(?!that )(the user explicitly referenced\.)")

SANITIZE_DSH_FILEREF_REPLACEMENT = r"\1that \2"

SANITIZE_DSH_FILEREF_LOWER = "are paths the user explicitly referenced"

SANITIZE_BRAND_RE = re.compile(r"DeepSeek[ \t]+Harness", re.IGNORECASE)

SANITIZE_BRAND_REPLACEMENT = "DeepSeek"

SANITIZE_BRAND_LOWER = "harness"

SANITIZE_REI_FOLD = str.maketrans({0x130: "i", 0x131: "i", 0x17F: "s"})

SANITIZE_BARE_HDR_LOWER = SANITIZE_BILLING_HDR_NAMES[0]

SANITIZE_BILLING_LOWER = tuple(name.lower() for name in SANITIZE_BILLING_HDR_NAMES)

SANITIZE_OMO_JUNIOR_LOWER = SANITIZE_OMO_JUNIOR_RE.pattern.lower()

SANITIZE_IDENTITY_LOWER = SANITIZE_IDENTITY_VERBS

def has_fingerprint(text, identity=True, billing=True, brand=None):
    if not isinstance(text, str) or not text:
        return False
    brand = identity if brand is None else bool(brand)
    # 三个特例字符几乎从不出现：先做三次 C 速度探测，命中才走归一化副本，
    # 常规文本只付一次 lower()。
    if "\u0130" in text or "\u0131" in text or "\u017f" in text:
        low = text.translate(SANITIZE_REI_FOLD).lower()
    else:
        low = text.lower()
    for f in SANITIZE_FEATURES:
        if not billing and f.lower() in SANITIZE_BILLING_LOWER:
            continue
        if f.lower() in low:
            return True
    if ((billing and SANITIZE_BARE_HDR_LOWER in low)
            or SANITIZE_OMO_JUNIOR_LOWER in low
            or (billing and "cc_" in low)):
        return True
    if not identity:
        return False
    # SANITIZE_FEATURES 只登记了首字母大写的 "You are Claude Code"；这里用
    # 小写字面量补齐大小写混排的 system 文本，命中后才走 sanitize_text 的正则。
    if SANITIZE_CLAUDE_CODE_LOWER in low:
        return True
    # TraeCode 自述句：廉价字面量探测，命中才走正则。
    if (SANITIZE_TRAECODE_LOWER in low
            and SANITIZE_TRAECODE_RE.search(text) is not None):
        return True
    # 品牌词缩减：仅在身份提示词作用域（system/developer）或显式开启时启用。
    if (brand and SANITIZE_BRAND_LOWER in low
            and SANITIZE_BRAND_RE.search(text) is not None):
        return True
    # GUI 描述段：先做一次字面量探测，命中才走正则。
    if (SANITIZE_DSH_GUI_LOWER in low
            and SANITIZE_DSH_GUI_RE.search(text) is not None):
        return True
    # 文件引用段：同一条廉价前置探测，命中才走正则。
    if (SANITIZE_DSH_FILEREF_LOWER in low
            and SANITIZE_DSH_FILEREF_RE.search(text) is not None):
        return True
    # 动词短语只是廉价前置筛：真命中与否交给正则判定。这样 "powered by" 出现在
    # 与自我介绍无关的句子（工具/插件的产品描述）时不会走进 sanitize_text 的其余
    # 清洗步骤，也不会白白改写。
    if not any(needle in low for needle in SANITIZE_IDENTITY_LOWER):
        return False
    return SANITIZE_IDENTITY_RE.search(text) is not None

SANITIZE_LOOSE_BILLING = os.environ.get(
    "WB_SANITIZE_LOOSE_BILLING", "0").strip().lower() in ("1", "true", "yes", "on")

SANITIZE_BILLING_PREFIX_RE = re.compile(
    r"(?i)^[ \t]*x-anthropic-billing-(?:header|hdr)[ \t]*:[ \t]*"
    r"(?:(?:cc_[a-z0-9_]+|cch)=[^\s;]*(?:[ \t]*;[ \t]*|[ \t]+|$))*"
)

def _sanitize_text_impl(text, identity=True, billing=True, brand=None):
    if not isinstance(text, str) or not text:
        return text
    brand = identity if brand is None else bool(brand)
    if not has_fingerprint(text, identity=identity, billing=billing, brand=brand):
        return text
    # Keep the rewrite deliberately narrow: do not globally remove
    # "OhMyOpenCode" or "Sisyphus-Junior", because either token alone is
    # accepted by the upstream. Only the confirmed contiguous fingerprint is
    # neutralized.
    text = SANITIZE_OMO_JUNIOR_RE.sub("Sisyphus-Junior - Focused executor", text)
    if identity:
        # Claude Code 自述首段先整句换掉：它本身就是 SANITIZE_FEATURES 里的指纹。
        text = SANITIZE_CLAUDE_CODE_INTRO_RE.sub(
            SANITIZE_CLAUDE_CODE_INTRO_REPLACEMENT, text)
        # Codex 自述首段先整句换掉：它本身就是 SANITIZE_FEATURES 里的指纹。
        text = SANITIZE_CODEX_INTRO_RE.sub(SANITIZE_CODEX_INTRO_REPLACEMENT, text)
        # Trae（TraeCode）自述句：只删 "in TraeCode" 这段渠道指纹。
        text = SANITIZE_TRAECODE_RE.sub(SANITIZE_TRAECODE_REPLACEMENT, text)
        text = SANITIZE_IDENTITY_RE.sub(SANITIZE_IDENTITY_REPLACEMENT, text)
        # GUI 描述段单独一条规则：锚定整句并同步缩减句中品牌词。
        text = SANITIZE_DSH_GUI_RE.sub(SANITIZE_DSH_GUI_REPLACEMENT, text)
        # 文件引用段：只补一个词，打断整段连续匹配。
        text = SANITIZE_DSH_FILEREF_RE.sub(SANITIZE_DSH_FILEREF_REPLACEMENT, text)
    if brand:
        text = SANITIZE_BRAND_RE.sub(SANITIZE_BRAND_REPLACEMENT, text)
    for old, new in SANITIZE_REWRITES:
        text = text.replace(old, new)
    if billing:
        # Preserve the historical unscoped entry point. Message processing
        # passes billing=False and uses sanitize_billing_metadata_prefix().
        text = SANITIZE_HDR_LINE_RE.sub("", text)
        text = SANITIZE_HDR_RE.sub("", text)
        if "cc_" in text:
            prev = ""
            while prev != text:
                prev = text
                text = SANITIZE_KV_RE.sub("", text)
        # The bare header is the last rewrite: has_fingerprint() matches this
        # exact key, so replacing it earlier would leave a value the fast path
        # ignores.
        text = SANITIZE_BARE_HDR_RE.sub("anthropic-header", text)
    return text.strip()

def sanitize_text(text, identity=True, billing=True, brand=None):
    """Entry point with the global switch applied."""
    if not _SANITIZE_ENABLED:
        return text
    return _sanitize_text_impl(text, identity=identity, billing=billing, brand=brand)

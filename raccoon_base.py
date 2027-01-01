# -*- coding: utf-8 -*-
"""基础层：日志、常量与默认值、通用工具。

从 ``raccoon_client.py`` 的原有 ``# ----`` 分节机械搬移而来；行为与拆分前逐字等价。
跨模块的纯工具/常量由各子模块直接 import；只有测试会 monkeypatch 或存在循环依赖的
名字才在调用点通过 ``raccoon_client`` 晚绑定读取。各子模块不再依赖门面代理。
"""

import base64
import datetime
import hmac
import json
import os
import platform
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


def log(message):
    """调试日志：RACCOON_DEBUG=1 时写 stderr，默认静默。"""
    if os.environ.get("RACCOON_DEBUG", "").strip().lower() not in ("1", "true", "yes", "on"):
        return
    try:
        import sys
        sys.stderr.write("[raccoon] %s\n" % message)
    except Exception:  # noqa: BLE001
        pass


# ---------------------------------------------------------------------------
# 常量与默认值
# ---------------------------------------------------------------------------

LLM_BASE = (os.environ.get("WB_RACCOON_LLM_BASE")
            or "https://xiaohuanxiong.com/api/web/llm/v2").rstrip("/")
AUTH_BASE = (os.environ.get("WB_RACCOON_AUTH_BASE")
             or "https://xiaohuanxiong.com/api/web/auth/v1").rstrip("/")
POINTS_BASE = (os.environ.get("WB_RACCOON_POINTS_BASE")
               or "https://xiaohuanxiong.com/api/web/points/v1").rstrip("/")
#: 2026-12-09 起每日积分改走 points/v2 的 prepare + daily-claim 两步。
POINTS_V2_BASE = (os.environ.get("WB_RACCOON_POINTS_V2_BASE")
                  or "https://xiaohuanxiong.com/api/web/points/v2").rstrip("/")
ORIGIN = (os.environ.get("WB_RACCOON_ORIGIN")
          or "https://xiaohuanxiong.com").rstrip("/")

EP_CHAT = "/chat/completions"
EP_CATALOG = "/model_catalog"
EP_IMAGES_GEN = "/images/gen"
EP_IMAGES_EDIT = "/images/edits"
EP_REFRESH = "/refresh"
EP_LOGIN_CODE = "/login_with_authorization_code"
EP_USER_INFO = "/user_info"
EP_IAM_CONFIRM = "/iam/confirm"
EP_DEVICE_BIND = "/devices_current_bind"
EP_DEVICE_HEARTBEAT = "/devices_current_heartbeat"
EP_BALANCE = "/balance"
EP_BILLS = "/bills"
EP_DAILY_CLAIM_PREPARE = "/daily-claim/prepare"
EP_DAILY_CLAIM = "/daily-claim"
#: 只读开关/领取状态（daily_point_claim）；不在 POINTS_BASE 下，走 ORIGIN 拼绝对路径。
EP_SETTING_INFO = "/api/web/office/v3/setting_info"
#: 每日积分领取入口（上游要求阿里云验证码，只能人工点）。`/work/home` 是官方页面
#: 上「领取积分」按钮所在页（niyou #182 浏览器实测）：页面在浏览器会话内自己
#: prepare + daily-claim，网关只给入口并回读流水确认，不代领、不碰验证码。
CLAIM_PAGE = ORIGIN + "/work/home"

#: prepare 之后等多久重读流水（上游放行时到账记录晚几秒落库）。
DAILY_GRANT_SETTLE_SECONDS = 5.0
#: 自动签到最早几点（北京时间）。凌晨上游账单未同步，探测拿不到真实到账
#: 状态；mickeu/raccoon-gateway d8efbef 实测同样结论，改为 08:00 后再跑。
CHECKIN_EARLIEST_HOUR = 8
BILLS_INCOME_QUERY = "paging.limit=100&type=income"
BILLS_RECENT_QUERY = "paging.limit=%d&type=all&paging.offset=0"
#: /points/v2/bills 分页（type=income + cursor；官方插件 100/页最多 5 页）。
BILLS_V2_LIMIT = 100
BILLS_V2_MAX_PAGES = 5

DEFAULT_MODEL = "raccoon-8c4485"
#: 目录里常没有条目、但客户端内置默认档确实可调的模型（resolve_model / 选号放行）。
MODEL_EXTRA_ALLOWED = ("raccoon-chat-ml-5-5",)
IMAGE_MODEL_ID = "raccoon-image-gen"
IMAGE_ALIASES = (
    "gpt-image-1",
    "gpt-image-1-mini",
    "gpt-image-2",
    "gpt-image-2.5",
    "dall-e-2",
    "dall-e-3",
)
SEED_MODELS = (DEFAULT_MODEL,)

MAX_IMAGE_EDGE = 3840
MAX_IMAGE_PIXELS = 3840 * 2160
MAX_IMAGE_EDIT_COUNT = 16
MAX_TOKEN_LENGTH = 8192

DEFAULT_CLIENT_VERSION = "v1.3.2"
#: chat 路径（SDK 指纹）单独用桌面端 1.3.9：nircikt 0.4.27 的 2027-01-01 MITM 抓包
#: （seq 309/310/320/335）实测 1.3.9 chat 头为 x-client-version: v1.3.9；chat 走
#: AsyncOpenAI/Python 2.8.0 UA，不依赖管理面 Electron UA，因此可以跟管理面分开升。
#: 管理面/目录/积分仍用 DEFAULT_CLIENT_VERSION（v1.3.2，UA 同版本生成）。
CHAT_CLIENT_VERSION = "v1.3.9"
CLIENT_NAME = "@raccoon/office-desktop"
CLIENT_PLATFORM = "desktop-windows-x64"
CLIENT_CHANNEL = "official"
#: chat SDK 指纹固定为官方 Windows 基线（与 x-client-platform: desktop-windows-x64
#: 自洽）；此前容器按宿主 sys.platform 发 Linux/x64，与 windows-x64 平台矛盾。
CHAT_STAINLESS_OS = "Windows"
CHAT_STAINLESS_ARCH = "other:amd64"
CHAT_READ_TIMEOUT = "1200.0"
#: 出站 UA 与请求头自称的桌面端人设保持一致（`x-client-platform: desktop-windows-x64`）。
#: niyou 64d5d2a（#122/#111）同款：自报网关家门、或与人设矛盾的 UA，是 200109
#: 「非官方客户端」排查里最可疑的自识别信号（作者声明不等于唯一成因）。
#: 版本号对齐桌面端 v1.3.2（niyou c729e368 / rsfree 46b6c3e1）；Chrome/Electron 段沿用
#: 本仓既有取值（与 niyou 默认 UA 一致，rsfree 记的是 146/41，本地未抓包实测，不混拼）。
#: 管理面（目录/积分/绑定等）UA 覆盖；chat 走官方 SDK 指纹，不受此覆盖。
_UA_OVERRIDE = os.environ.get("WB_RACCOON_USER_AGENT")
#: 官方桌面端 chat 的 Python SDK 指纹（niyou #171 / 601d870，SDK 2.8.0）。
#: 该指纹只用于 chat；管理接口/目录/积分仍用桌面端 UA（_UA_OVERRIDE 只作用于那里）。
SDK_VERSION = "2.8.0"
SDK_PYTHON_VERSION = "3.12.13"
CHAT_USER_AGENT = "AsyncOpenAI/Python " + SDK_VERSION


def _desktop_ua(version):
    """按 x-client-version 生成桌面端 UA：版本号与请求头必须是同一个身份。"""
    ver = str(version or DEFAULT_CLIENT_VERSION).strip().lstrip("vV")
    if not ver:
        ver = DEFAULT_CLIENT_VERSION.lstrip("v")
    return ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "RaccoonDesktop/%s Chrome/130.0.6723.118 "
            "Electron/33.2.0 Safari/537.36" % ver)


USER_AGENT = _UA_OVERRIDE or _desktop_ua(DEFAULT_CLIENT_VERSION)

#: 续期返回的票短于 5 分钟即判定为 30 天 IAM 会话到顶（防止续期风暴）。
SESSION_CAP_WINDOW = 300.0
#: 换到健康新票（剩余 > 10 分钟）才解除到顶标记。
SESSION_CAP_RECOVER = 600.0
#: 临期主动续期窗口（6 小时）。
REFRESH_SKEW = 21600.0

CATALOG_TTL = 600.0
OAUTH_TTL = 600.0
BUSY_WAIT_SECONDS = 10.0
SOFT_COOLDOWN = 60.0
SOFT_COOLDOWN_MAX = 600.0
RATE_ERR_CAP = 6
RATE_WINDOW_SECONDS = 60.0
HOURLY_WINDOW_SECONDS = 3600.0
RATE_PENALTY_WINDOW = 600.0
RATE_RETRY_BACKOFF_BASE = 0.25
RATE_RETRY_BACKOFF_MAX = 2.0
ERR_THRESHOLD = 3
ERR_COOLDOWN = 600.0
CREDIT_COOLDOWN = 43200.0
AUTH_COOLDOWN = 60.0
AUTH_COOLDOWN_MAX = 1800.0
AUTH_ERR_CAP = 6
ERROR_BODY_MAX = 256 * 1024
IMAGE_BODY_LIMIT = 64 * 1024 * 1024

#: 出站字段白名单：上游对未知顶层字段回 500 "Unexpected keyword argument"，
#: 白名单外的字段一律丢弃（宁可少传参数，不可整请求 500）。
CHAT_FIELD_ALLOWLIST = (
    "model", "messages", "stream", "stream_options", "max_tokens",
    "tools", "tool_choice", "stop", "extra_body", "top_p",
    "raccoon_thinking_level",
)
#: 上游原生思考档位（rsfree 70ec873 实测：顶层 `raccoon_thinking_level` 才生效，
#: `raccoon_thinking` 无效；目录 `params.raccoon_thinking` 声明 supported /
#: display_levels / default_level）。只在客户端显式传时放行，不做默认注入；
#: v1 非流式实测无效，只对流式（v2）有意义。
RACCOON_THINKING_LEVELS = ("off", "level_1", "level_2", "level_3", "level_4", "level_5")
#: 标准 effort 与原生档位（niyou #179）；未列出的标准值不猜原生档位。
_RACCOON_EFFORT_TO_LEVEL = {
    "off": "off", "none": "off", "disabled": "off", "false": "off",
    "minimal": "level_1", "low": "level_1",
    "medium": "level_3", "med": "level_3", "normal": "level_3", "auto": "level_3",
    "high": "level_5", "xhigh": "level_5", "very_high": "level_5", "max": "level_5",
    "level_1": "level_1", "level_2": "level_2", "level_3": "level_3",
    "level_4": "level_4", "level_5": "level_5",
}
_RACCOON_LEVEL_TO_EFFORT = {
    "level_1": "low", "level_2": "low", "level_3": "medium",
    "level_4": "high", "level_5": "max",
}
#: 官方目录声明 can_disable=false 的思考模型（niyou d28856d / #179）。
#: 仅在目录缓存没有给出 canDisableThinking 时兜底；目录声明优先。
_RACCOON_NO_DISABLE_MODELS = frozenset({
    "raccoon-090dd3",
    "raccoon-19b265",
    "raccoon-405a1c",
    "sn-minimax-m4",
    "sn-glm-5-4",
    "sn-kimi-k3-1-pro",
    "sn-glm-5-3-flash",
})
#: 上游只认 max_tokens；max_completion_tokens / max_output_tokens 会被静默丢弃。
MAX_TOKENS_KEYS = ("max_tokens", "max_completion_tokens", "max_output_tokens")
#: 思考吃光额度时把 max_tokens 抬到这个值重试一次。
ESCALATED_MAX_TOKENS = 8192
#: 上下文压缩（compaction）请求的最小输出预算（ShourGG v1.2.13 同口径）。
#: 摘要在客户端给的默认上限处截断会漏出未闭合 <analysis>；配 0 关闭。
COMPACT_MIN_MAX_TOKENS = 32768
#: 账号级风控限制（200108/200109）：本地实测 2h33m 仍被拦、3h21m 已恢复；
#: rsfree 2026-12-15 实测约 7h 才自动解、锁期内重试可能加重标记 → 停放 4h。
RESTRICT_TTL = 14400.0
RESTRICT_JITTER = 600.0
#: 200114「当前请求无权访问模型服务」软冷却：只写 cool_until，不写账号级
#: restricted_until（避免把同号仍可用的 v1 非流式/控制面一起停掉）。默认 30 分钟：
#: #2917 实证账号级 200114 数日不退、高频重试无益，#2969 的 5 分钟只是插件作者自定。
MODEL_DENIED_COOLDOWN = 1800.0
#: 空 body 403（火山 WAF 拦机房出口 IP，带 X-TT-System-Error: 3）短冷却，不刷 token。
EDGE_DENIED_COOLDOWN = 60.0
#: 账号级风控业务码整号停手时长（niyou #171，200108 12h / 200109 4h）。
RISK_CONTROL_COOLDOWNS = {"200108": 12 * 3600.0, "200109": 4 * 3600.0}
#: 2026-12-19 线上实测 40 次/小时硬门会误拦正常用量（2 账号 14 分钟 80 成功即撞限），
#: 且 12-18 单号 1h 曾 360 成功无 200109 —— 与上游「约 50 次」说法不符。改为默认关闭（0），
#: 仅在明确需要时显式配 1..50；0 = 关闭。
HOURLY_LIMIT_DEFAULT = 0
HOURLY_LIMIT_MAX = 50
#: 生图遇到上游排队限流（200103）时原地等待重试的次数与间隔。
IMAGE_LIMITER_RETRIES = 3
IMAGE_LIMITER_WAIT = 2.0
#: 上游正文超时：流式为首帧后相邻数据空闲上限，非流式是读完正文的总预算。
BODY_TIMEOUT = 300.0
#: 封禁/风控告警：同类事件同一账号的去重窗口。
ALERT_DEDUP = 1800.0

_BEIJING_TZ = datetime.timezone(datetime.timedelta(hours=8))

DEFAULTS = {
    "enabled": False,
    "timeout_seconds": 30.0,
    "stream_timeout_seconds": 600.0,
    "body_timeout_seconds": BODY_TIMEOUT,
    "stream_heartbeat_seconds": 15.0,
    "image_timeout_seconds": 300.0,
    "image_cost_points": 0.0,
    "models_ttl_seconds": CATALOG_TTL,
    "max_concurrent": 2,
    "hourly_limit": HOURLY_LIMIT_DEFAULT,
    "busy_wait_seconds": BUSY_WAIT_SECONDS,
    "client_version": DEFAULT_CLIENT_VERSION,
    "chat_client_version": CHAT_CLIENT_VERSION,
    "min_output_tokens": 2048,
    #: 压缩请求的最小输出预算；0 = 关闭。
    "compact_min_max_tokens": COMPACT_MIN_MAX_TOKENS,
    #: 伪压缩幻觉守卫（响应侧硬剥离 + 历史脱毒）；默认开。
    "compact_hallucination_guard": True,
    "strip_temperature": True,
    "include_upstream_hidden": True,
    "images_enabled": True,
    "credits_auto_claim": True,
    "callback_base": "",
    "client_dirs": [],
    "soft_cooldown_seconds": SOFT_COOLDOWN,
    "soft_cooldown_max_seconds": SOFT_COOLDOWN_MAX,
    "model_denied_cooldown_seconds": MODEL_DENIED_COOLDOWN,
    "edge_cooldown_seconds": EDGE_DENIED_COOLDOWN,
    "err_cooldown_seconds": ERR_COOLDOWN,
    "err_threshold": ERR_THRESHOLD,
    "credit_cooldown_seconds": CREDIT_COOLDOWN,
    "auth_cooldown_seconds": AUTH_COOLDOWN,
    "auth_cooldown_max_seconds": AUTH_COOLDOWN_MAX,
    "refresh_skew_seconds": REFRESH_SKEW,
    #: 目录非空时拒绝未知模型（上游会静默回落默认模型并返回 200）。
    "strict_models": True,
    #: 模型别名：精确键或 `前缀*` → 目标模型 id。
    "model_aliases": {},
    #: 思考复读守卫。
    "loop_guard": True,
    #: 思考吃光额度（正文空 + finish=length）时抬额度重试一次。
    "reasoning_escalation": True,
    #: 桌面端导入的账号是否允许自动续期（默认关：避免把官方客户端顶掉登录）。
    "refresh_desktop_imports": False,
    #: 额外放行的出站顶层字段（白名单之外的一律丢弃）。
    "chat_extra_fields": [],
    "restrict_ttl_seconds": RESTRICT_TTL,
    "restrict_jitter_seconds": RESTRICT_JITTER,
    "image_limiter_retries": IMAGE_LIMITER_RETRIES,
    "image_limiter_wait_seconds": IMAGE_LIMITER_WAIT,
    "image_timeout_retries": 2,
    #: 账号级风控/封禁的 webhook 告警（留空关闭）。
    "alert_webhook_url": "",
    "alert_webhook_kind": "json",
    "alert_dedup_seconds": ALERT_DEDUP,
}


_THINK_TAG_RE = re.compile(r"</?(?:thinking|reason|thought)>", re.I)
_MAX_TOKENS_RANGE_RE = re.compile(
    r"max_tokens[^\[\]]{0,40}\[\s*(\d+)\s*,\s*(\d+)\s*\]", re.I)
_SIZE_RE = re.compile(r"^\s*(\d{1,5})\s*[xX*×]\s*(\d{1,5})\s*$")


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------

def _positive_float(value, default, low, high):
    try:
        out = float(value)
    except (TypeError, ValueError):
        return float(default)
    return min(max(out, float(low)), float(high))


def _truthy_flag(value):
    """布尔开关：默认关闭的键要能吃 JSON 里的 true/1/"on" 等写法。"""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _positive_int(value, default, low, high):
    try:
        out = int(value)
    except (TypeError, ValueError):
        return int(default)
    return min(max(out, int(low)), int(high))


def _hourly_limit(value):
    """单号 1h 成功调用预算：0=关，上限 50；WB_RACCOON_HOURLY_LIMIT 覆盖配置。"""
    out = _positive_int(value, DEFAULTS["hourly_limit"], 0, HOURLY_LIMIT_MAX)
    env = os.environ.get("WB_RACCOON_HOURLY_LIMIT", "").strip()
    if env:
        try:
            env_n = int(env)
        except (TypeError, ValueError):
            env_n = None
        if env_n is not None and 0 <= env_n <= HOURLY_LIMIT_MAX:
            out = env_n
    return out


def _alert_kind(value):
    kind = str(value or "").strip().lower()
    return kind if kind in ("json", "feishu", "wecom") else "json"


_ALERT_LOCK = threading.Lock()
_ALERT_SENT = {}


def _alert_webhook(config, event, message, uid=""):
    """账号级风控/封禁告警：同一事件同一账号在去重窗口内只发一次，异步入队发送。"""
    cfg = config or {}
    url = str(cfg.get("alert_webhook_url") or "").strip()
    if not url:
        return False
    key = "%s|%s" % (event, uid or "-")
    dedup = float(cfg.get("alert_dedup_seconds", ALERT_DEDUP) or 0.0)
    now = time.time()
    with _ALERT_LOCK:
        if dedup > 0.0 and now - float(_ALERT_SENT.get(key, 0.0)) < dedup:
            return False
        _ALERT_SENT[key] = now
        if len(_ALERT_SENT) > 512:
            for old in list(_ALERT_SENT)[:256]:
                _ALERT_SENT.pop(old, None)
    text = "[raccoon2api] %s%s\n%s" % (
        event, (" uid=" + str(uid)) if uid else "", str(message or "")[:500])
    if _alert_kind(cfg.get("alert_webhook_kind")) == "feishu":
        payload = {"msg_type": "text", "content": {"text": text}}
    elif _alert_kind(cfg.get("alert_webhook_kind")) == "wecom":
        payload = {"msgtype": "text", "text": {"content": text}}
    else:
        payload = {"text": text, "event": event, "uid": str(uid or ""),
                   "message": str(message or "")[:500]}
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")

    def _post():
        try:
            req = urllib.request.Request(
                url, data=body, method="POST",
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=8) as resp:
                resp.read(4096)
        except Exception as exc:  # noqa: BLE001
            log("webhook 告警发送失败：%r" % exc)

    threading.Thread(target=_post, daemon=True).start()
    return True


def _beijing_today(now=None):
    ts = time.time() if now is None else float(now)
    return datetime.datetime.fromtimestamp(ts, _BEIJING_TZ).strftime("%Y-%m-%d")


def _beijing_hour(now=None):
    ts = time.time() if now is None else float(now)
    return datetime.datetime.fromtimestamp(ts, _BEIJING_TZ).hour


def _beijing_iso(now=None):
    ts = time.time() if now is None else float(now)
    return datetime.datetime.fromtimestamp(ts, _BEIJING_TZ).isoformat(timespec="seconds")


def _strip_bearer(raw):
    val = str(raw or "").strip()
    while len(val) > 6 and val[:6].lower() == "bearer":
        rest = val[6:]
        if not rest[:1].isspace():
            break
        val = rest.lstrip()
    return val


def _const_eq(a, b):
    """常量时间字符串比较：encode 成 bytes 后再 compare_digest。

    直接对 str 调 hmac.compare_digest 遇非 ASCII 字符会抛 TypeError（→ 500），
    统一 encode 后比较，非 ASCII 凭据只是普通的不匹配（→ 401）。
    """
    try:
        left = a if isinstance(a, bytes) else str(a).encode("utf-8")
        right = b if isinstance(b, bytes) else str(b).encode("utf-8")
        return hmac.compare_digest(left, right)
    except (TypeError, ValueError):
        return False


def _update_message_digest(hasher, role, content):
    """把一条消息的角色/内容轻量喂给 hashlib（供 session key / session id 用）。

    不序列化整条消息：文本块全文参与；图片等大块只记长度 + 首尾各 64 字符，
    避免对含 MB 级 base64 图片的 content 做 json.dumps / 整段 encode。
    """
    hasher.update(("r:%s|" % (role or "")).encode("utf-8", "replace"))
    if isinstance(content, str):
        hasher.update(b"s:")
        hasher.update(content.encode("utf-8", "replace"))
        hasher.update(b"|")
        return
    if isinstance(content, (list, tuple)):
        hasher.update(b"l:")
        for block in content:
            if isinstance(block, str):
                hasher.update(b"t:")
                hasher.update(block.encode("utf-8", "replace"))
                hasher.update(b"|")
                continue
            if not isinstance(block, dict):
                continue
            btype = str(block.get("type") or "")
            hasher.update(btype.encode("utf-8", "replace") + b":")
            text = block.get("text")
            if isinstance(text, str):
                hasher.update(text.encode("utf-8", "replace"))
            else:
                url = block.get("image_url")
                if isinstance(url, dict):
                    url = url.get("url")
                if isinstance(url, str):
                    hasher.update(str(len(url)).encode("ascii") + b":")
                    hasher.update(url[:64].encode("utf-8", "replace"))
                    if len(url) > 64:
                        hasher.update(url[-64:].encode("utf-8", "replace"))
            hasher.update(b"|")
        hasher.update(b";")
        return
    if content is not None:
        hasher.update(repr(content).encode("utf-8", "replace"))
    hasher.update(b"|")


def _b64url_decode(segment):
    seg = str(segment or "").strip()
    pad = (-len(seg)) % 4
    if pad:
        seg += "=" * pad
    return base64.urlsafe_b64decode(seg.encode("ascii"))


def _jwt_payload(token):
    token = _strip_bearer(token)
    parts = token.split(".")
    if len(parts) < 2 or not parts[1].strip():
        return None
    try:
        raw = _b64url_decode(parts[1])
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _normalize_millis(value):
    try:
        n = int(float(value))
    except (TypeError, ValueError):
        return 0
    if n <= 0:
        return 0
    if n < 100_000_000_000:
        return n * 1000
    return n


def _parse_ts_millis(value):
    if value is None or value == "":
        return 0
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _normalize_millis(value)
    text = str(value).strip()
    if not text:
        return 0
    try:
        return _normalize_millis(float(text))
    except ValueError:
        pass
    try:
        iso = text[:-1] + "+00:00" if text.endswith("Z") else text
        dt = datetime.datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_BEIJING_TZ)
        return int(dt.timestamp() * 1000)
    except Exception:
        return 0


def _parse_iso_seconds(value):
    text = str(value or "").strip()
    if not text:
        return 0.0
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_BEIJING_TZ)
        return dt.timestamp()
    except Exception:
        return 0.0


def _jwt_expiry_ms(token):
    claims = _jwt_payload(token)
    if not claims:
        return 0
    return _parse_ts_millis(claims.get("exp"))


def _jwt_user_id(token):
    claims = _jwt_payload(token)
    if not claims:
        return ""
    for key in ("uid", "user_id", "userId", "id", "sub"):
        val = str(claims.get(key) or "").strip()
        if val:
            return val
    return ""


def _is_iam_token(token):
    claims = _jwt_payload(token)
    if not claims:
        return False
    iss = str(claims.get("iss") or "").strip().lower()
    return iss.endswith("/iam")


def _has_valid_refresh_token(access, refresh):
    rt = _strip_bearer(refresh)
    if not rt or _is_iam_token(access):
        return False
    at = _strip_bearer(access)
    return (not at) or (rt != at)


def _fmt_duration(seconds):
    seconds = int(max(0, seconds))
    hours, rest = divmod(seconds, 3600)
    minutes, _ = divmod(rest, 60)
    if hours:
        return "%dh%dm" % (hours, minutes)
    return "%dm" % minutes


def _mask_token(token):
    t = str(token or "")
    if len(t) <= 12:
        return "***" if t else ""
    return t[:6] + "…" + t[-4:]


def _mask_phone(phone):
    """脱敏手机号（138****8000）：服务端已脱敏的原样保留，否则只留前 3 后 4。"""
    text = str(phone or "").strip()
    if not text:
        return ""
    if "*" in text:
        return text[:40]
    digits = "".join(ch for ch in text if ch.isdigit())
    if len(digits) >= 7:
        return digits[:3] + "****" + digits[-4:]
    return "****"


def _norm_version(value):
    v = str(value or "").strip()
    if not v:
        return DEFAULT_CLIENT_VERSION
    return v if v.startswith("v") else ("v" + v)


def _client_headers(config=None):
    ver = _norm_version((config or {}).get("client_version"))
    return {
        "x-client-name": CLIENT_NAME,
        "x-client-platform": CLIENT_PLATFORM,
        "x-client-version": ver,
        "x-client-channel": CLIENT_CHANNEL,
    }


def _sdk_client_headers(config=None):
    """官方桌面端 chat 的完整指纹（1.3.9 MITM 基线 + niyou #171 / 601d870）。

    桌面端 chat 是 AsyncOpenAI Python SDK 形状：SDK 版本/运行时 + x-client-* +
    每轮 Session/Turn 必须成组出现。管理面/目录/积分仍走 _client_headers。
    chat 不再混入控制面的 X-Client-Device-ID。chat 的 x-client-version 用
    chat_client_version（默认 v1.3.9），与只看 client_version 的管理面分开。
    """
    cfg = config or {}
    h = _client_headers(cfg)
    h["x-client-version"] = _norm_version(cfg.get("chat_client_version") or CHAT_CLIENT_VERSION)
    h.update({
        "User-Agent": CHAT_USER_AGENT,
        "X-Stainless-Lang": "python",
        "X-Stainless-Package-Version": SDK_VERSION,
        "X-Stainless-OS": CHAT_STAINLESS_OS,
        "X-Stainless-Arch": CHAT_STAINLESS_ARCH,
        "X-Stainless-Runtime": "CPython",
        "X-Stainless-Runtime-Version": SDK_PYTHON_VERSION,
        "X-Stainless-Async": "async:asyncio",
        "X-Stainless-Retry-Count": "0",
        "X-Stainless-Read-Timeout": CHAT_READ_TIMEOUT,
        "X-Stainless-Raw-Response": "true",
        "X-Client-OS-Version": "10.0.26100",
    })
    h.pop("X-Client-Device-ID", None)
    h.pop("x-client-device-id", None)
    return h

# -*- coding: utf-8 -*-
"""商汤小浣熊（Raccoon / office-raccoon）原生客户端与账号池 —— 门面模块。

单进程 Python 3.9+ 标准库实现：参照 `wb_codearts.py` 的第 3 出口模式，作为第 4 独立出口
(`realm="raccoon"`) 接入 workbuddy2api-hub。

实现已按原 `# ----` 分节拆分到同目录的 `raccoon_*` 子模块：

- ``raccoon_errors``  异常类型（零依赖，不 import 其它 raccoon 模块）
- ``raccoon_base``    日志、常量与默认值、通用工具
- ``raccoon_http``    HTTP opener / transport 与错误精准分类
- ``raccoon_config``  配置读写与账号文件读写
- ``raccoon_pool``    账号与账号池
- ``raccoon_auth``    单飞续期、IAM 确认、资料与可信设备
- ``raccoon_oauth``   登录、授权码兑换、凭证导入、桌面端扫描
- ``raccoon_catalog`` 模型目录
- ``raccoon_stream``  对话构建、SSE 预读、流式包装与 open_chat
- ``raccoon_image``   生图 / 改图
- ``raccoon_points``  积分查询、打卡与每日签到
- ``raccoon_admin``   概览、健康检查与管理操作

本模块只做重导出：拆分前可通过 ``from raccoon_client import X`` /
``raccoon_client.X`` 取得的全部名字（含私有名字与常量）仍然可用。
子模块对纯工具/常量直接 import；测试会 monkeypatch 或存在循环依赖的名字
在调用点 `import raccoon_client` 晚绑定读取，因此
``mock.patch.object(raccoon_client, "...")`` 的语义与拆分前一致。
"""

import base64
import datetime
import hashlib
import hmac
import io
import json
import os
import platform
import queue
import random
import re
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

import raccoon_settings
import raccoon_socks5


from raccoon_errors import (
    RaccoonError, RaccoonUnavailable, UpstreamNotSent, RaccoonBusy, RaccoonAuthError,
    RaccoonBadRequest, RaccoonSlotFullError, RaccoonContextLimit,
    CONTEXT_LIMIT_MESSAGE, RaccoonNotFound,
    RaccoonConflict, RaccoonUpstreamError, RaccoonRestricted, RaccoonRejected,
    RaccoonServerError, RaccoonTimeout,
)

from raccoon_base import (
    log, LLM_BASE, AUTH_BASE, POINTS_BASE,
    POINTS_V2_BASE, ORIGIN, EP_CHAT, EP_CATALOG,
    EP_IMAGES_GEN, EP_IMAGES_EDIT, EP_REFRESH, EP_LOGIN_CODE,
    EP_USER_INFO, EP_IAM_CONFIRM, EP_DEVICE_BIND, EP_DEVICE_HEARTBEAT,
    EP_BALANCE, EP_BILLS, EP_DAILY_CLAIM_PREPARE, EP_DAILY_CLAIM, EP_SETTING_INFO,
    CLAIM_PAGE, DAILY_GRANT_SETTLE_SECONDS, CHECKIN_EARLIEST_HOUR, BILLS_INCOME_QUERY,
    BILLS_RECENT_QUERY, BILLS_V2_LIMIT, BILLS_V2_MAX_PAGES,
    DEFAULT_MODEL, MODEL_EXTRA_ALLOWED, IMAGE_MODEL_ID, IMAGE_ALIASES,
    SEED_MODELS, MAX_IMAGE_EDGE, MAX_IMAGE_PIXELS, MAX_IMAGE_EDIT_COUNT,
    MAX_TOKEN_LENGTH, DEFAULT_CLIENT_VERSION, CLIENT_NAME, CLIENT_PLATFORM,
    CLIENT_CHANNEL, _UA_OVERRIDE, SDK_VERSION, SDK_PYTHON_VERSION,
    CHAT_USER_AGENT, _desktop_ua, USER_AGENT, SESSION_CAP_WINDOW,
    SESSION_CAP_RECOVER, REFRESH_SKEW, CATALOG_TTL, OAUTH_TTL,
    BUSY_WAIT_SECONDS, SOFT_COOLDOWN, SOFT_COOLDOWN_MAX, RATE_ERR_CAP,
    RATE_WINDOW_SECONDS, HOURLY_WINDOW_SECONDS, RATE_PENALTY_WINDOW, RATE_RETRY_BACKOFF_BASE,
    RATE_RETRY_BACKOFF_MAX, ERR_THRESHOLD, ERR_COOLDOWN, CREDIT_COOLDOWN,
    AUTH_COOLDOWN, AUTH_COOLDOWN_MAX, AUTH_ERR_CAP, ERROR_BODY_MAX,
    IMAGE_BODY_LIMIT, CHAT_FIELD_ALLOWLIST, RACCOON_THINKING_LEVELS, _RACCOON_EFFORT_TO_LEVEL,
    _RACCOON_LEVEL_TO_EFFORT, _RACCOON_NO_DISABLE_MODELS, MAX_TOKENS_KEYS,
    ESCALATED_MAX_TOKENS, COMPACT_MIN_MAX_TOKENS, RESTRICT_TTL, RESTRICT_JITTER,
    MODEL_DENIED_COOLDOWN, EDGE_DENIED_COOLDOWN,
    RISK_CONTROL_COOLDOWNS, HOURLY_LIMIT_DEFAULT, HOURLY_LIMIT_MAX, IMAGE_LIMITER_RETRIES,
    IMAGE_LIMITER_WAIT, BODY_TIMEOUT, ALERT_DEDUP, _BEIJING_TZ,
    DEFAULTS, _THINK_TAG_RE, _MAX_TOKENS_RANGE_RE, _SIZE_RE,
    _positive_float, _truthy_flag, _positive_int, _hourly_limit,
    _alert_kind, _ALERT_LOCK, _ALERT_SENT, _alert_webhook,
    _beijing_today, _beijing_hour, _beijing_iso, _strip_bearer, _const_eq,
    _update_message_digest,
    _b64url_decode, _jwt_payload, _normalize_millis, _parse_ts_millis,
    _parse_iso_seconds, _jwt_expiry_ms, _jwt_user_id, _is_iam_token,
    _has_valid_refresh_token, _fmt_duration, _mask_token, _mask_phone, _norm_version,
    _client_headers, _sdk_client_headers,
)

from raccoon_http import (
    _OPENER_CACHE, _OPENER_LOCK, _DIRECT_OPENER, _opener,
    _quota_signal, _limiter_signal, _SERVICE_ERROR_RE, _service_error_signal,
    _model_service_denied_signal, _risk_control_code, _restricted_signal,
    _session_dead_signal, _rejection_signal,
    _content_filter_signal, _context_limit_signal, _param_error_signal, _queue_unavailable,
    _classify_error, _classify_stream_text, _error_text, _error_code, _raise_classified,
    _http, _json_http, _open_upstream, _upstream_record_body,
    upstream_timing_snapshot, reset_upstream_timing, upstream_pool_enabled,
    upstream_pool_clear,
)

from raccoon_config import (
    _LOCK, _clean_dirs, _clean_aliases, _clean_extra_fields,
    _normalize_config, load_config, save_config, configured,
    configured_config, masked_config, accounts_path, _safe_uid_filename,
    _atomic_write, _fsync_dir, _pick_first_text, _sanitize_auth_doc,
    load_auths, save_auth, delete_auth,
)

from raccoon_pool import (
    _POOLS, _POOLS_LOCK, RaccoonAccount, RaccoonPool,
    pool_for, invalidate_pool, _auth_headers,
)

from raccoon_auth import (
    _REFRESH_FLIGHTS, _REFRESH_FLIGHTS_LOCK, confirm_iam, _refresh_once,
    _ensure_token, _is_iam_confirm_required, refresh_uncertain, get_user_info,
    _device_name_of, _already_bound_error, _bind_device, bind_device,
)

from raccoon_oauth import (
    parse_callback_code, _exchange_authorization_code, _finish_login, _OAUTH_LOCK,
    _OAUTH_SESSIONS, OAuthSession, _gc_oauth, oauth_start,
    _complete_oauth_session, oauth_poll, oauth_callback, oauth_callback_get,
    _import_one_credential, import_credentials, _apply_import_meta, _is_under_extra,
    desktop_locations, desktop_scan, _mark_desktop_source, desktop_import,
)

from raccoon_catalog import (
    _CATALOG_CACHE, _CATALOG_LOCK, _as_float, _as_int,
    _raccoon_thinking_capability, _provider_catalog_doc, _save_provider_catalog, _normalize_catalog_entry,
    _parse_catalog, fetch_models, ensure_models, _format_model_entry,
    model_for_account, model_entries, catalog_id_set, models_meta, invalidate_models, refresh_models,
)

from raccoon_stream import (
    _normalize_tool_choice, _fold_max_tokens, _COMPACT_PHRASES, _COMPACT_ANCHORS,
    _msg_text, _has_md_compact_headers, _is_compaction_request, _compaction_floor,
    _request_mentions_analysis_tag, compact_guard_enabled, _output_floor, _apply_compaction_floor,
    _apply_field_allowlist, _LEGACY_THINKING_KEYS, _resolve_raccoon_thinking_meta, _lowest_raccoon_level,
    _has_high_and_max_raw_levels, _apply_raccoon_sampling_constraints, _standard_rule_level, _standard_effort,
    _normalize_thinking, build_chat_body, _clamp_max_tokens, _max_tokens_range_from_error,
    _wrap_json_as_sse, _ReplayRaw, _HeartbeatRaw, RaccoonStream,
    _peek_first_sse_frame, _safe_header_title, _SESSION_IDS, _SESSION_IDS_LOCK,
    SESSION_ID_TTL, SESSION_ID_CAP, _conversation_session_id, _chat_url,
    _client_chat_once, _rate_retry_backoff, open_chat,
)

from raccoon_image import (
    is_image_model, clamp_image_size, _sniff_image_type, _decode_image_input,
    _build_edit_multipart, image_cost_points, _image_cost_block, _learn_image_cost,
    _post_image, generate_image, edit_image,
)

from raccoon_points import (
    _CHECKIN_LOCKS, _CHECKIN_LOCKS_LOCK, _AUTO_CHECKIN_SUPPRESS, _AUTO_CHECKIN_LOCK,
    _AUTO_CHECKIN_STATE, AUTO_CHECKIN_MAX_ATTEMPTS, AUTO_CHECKIN_RETRY_GAP, fetch_balance,
    fetch_income_bills, _fetch_income_bills_v2, fetch_recent_bills, _earliest_daily_expiry,
    _check_daily_grant, _setting_claim_fields, _claim_business_day, fetch_daily_claim_state,
    credit_detail, _checkin_lock, checkin_account, probe_daily_claim,
    _checkin_account, _normalize_uids, checkin, _checkin,
    _auto_checkin_worker, _maybe_auto_checkin,
)

from raccoon_admin import (
    _HEALTH_CACHE, overview, health, invalidate_overview,
    enable, disable, remove, clear_cooldown,
    set_note, set_group, set_weight, set_reserve_credits,
    set_disabled_models, set_tasks_enabled, test_account, refresh_credits,
    keepalive, set_all, apply_proxy_slots, set_proxy_slot,
    drop_missing_bindings,
)

__all__ = [
    "log", "LLM_BASE", "AUTH_BASE", "POINTS_BASE", "POINTS_V2_BASE",
    "ORIGIN", "EP_CHAT", "EP_CATALOG", "EP_IMAGES_GEN", "EP_IMAGES_EDIT",
    "EP_REFRESH", "EP_LOGIN_CODE", "EP_USER_INFO", "EP_IAM_CONFIRM", "EP_DEVICE_BIND",
    "EP_DEVICE_HEARTBEAT", "EP_BALANCE", "EP_BILLS", "EP_DAILY_CLAIM_PREPARE", "EP_DAILY_CLAIM",
    "EP_SETTING_INFO", "CLAIM_PAGE", "DAILY_GRANT_SETTLE_SECONDS", "CHECKIN_EARLIEST_HOUR",
    "BILLS_INCOME_QUERY", "BILLS_RECENT_QUERY", "BILLS_V2_LIMIT", "BILLS_V2_MAX_PAGES",
    "DEFAULT_MODEL", "MODEL_EXTRA_ALLOWED", "IMAGE_MODEL_ID", "IMAGE_ALIASES", "SEED_MODELS", "MAX_IMAGE_EDGE",
    "MAX_IMAGE_PIXELS", "MAX_IMAGE_EDIT_COUNT", "MAX_TOKEN_LENGTH", "DEFAULT_CLIENT_VERSION", "CLIENT_NAME",
    "CLIENT_PLATFORM", "CLIENT_CHANNEL", "SDK_VERSION", "SDK_PYTHON_VERSION", "CHAT_USER_AGENT",
    "USER_AGENT", "SESSION_CAP_WINDOW", "SESSION_CAP_RECOVER", "REFRESH_SKEW", "CATALOG_TTL",
    "OAUTH_TTL", "BUSY_WAIT_SECONDS", "SOFT_COOLDOWN", "SOFT_COOLDOWN_MAX", "RATE_ERR_CAP",
    "RATE_WINDOW_SECONDS", "HOURLY_WINDOW_SECONDS", "RATE_PENALTY_WINDOW", "RATE_RETRY_BACKOFF_BASE", "RATE_RETRY_BACKOFF_MAX",
    "ERR_THRESHOLD", "ERR_COOLDOWN", "CREDIT_COOLDOWN", "AUTH_COOLDOWN", "AUTH_COOLDOWN_MAX",
    "AUTH_ERR_CAP", "ERROR_BODY_MAX", "IMAGE_BODY_LIMIT", "CHAT_FIELD_ALLOWLIST", "RACCOON_THINKING_LEVELS",
    "MAX_TOKENS_KEYS", "ESCALATED_MAX_TOKENS", "COMPACT_MIN_MAX_TOKENS", "RESTRICT_TTL",
    "RESTRICT_JITTER", "MODEL_DENIED_COOLDOWN", "EDGE_DENIED_COOLDOWN",
    "RISK_CONTROL_COOLDOWNS", "HOURLY_LIMIT_DEFAULT", "HOURLY_LIMIT_MAX", "IMAGE_LIMITER_RETRIES",
    "IMAGE_LIMITER_WAIT", "BODY_TIMEOUT", "ALERT_DEDUP", "DEFAULTS", "AUTO_CHECKIN_MAX_ATTEMPTS",
    "AUTO_CHECKIN_RETRY_GAP", "RaccoonError", "RaccoonUnavailable", "UpstreamNotSent", "RaccoonBusy", "RaccoonAuthError",
    "RaccoonBadRequest", "RaccoonSlotFullError", "RaccoonContextLimit", "CONTEXT_LIMIT_MESSAGE", "RaccoonNotFound", "RaccoonConflict",
    "RaccoonUpstreamError", "RaccoonRestricted", "RaccoonRejected", "RaccoonServerError", "RaccoonTimeout",
    "load_config", "save_config", "configured", "configured_config", "masked_config",
    "accounts_path", "load_auths", "save_auth", "delete_auth", "RaccoonAccount",
    "RaccoonPool", "pool_for", "invalidate_pool", "confirm_iam", "refresh_uncertain", "get_user_info",
    "bind_device", "parse_callback_code", "OAuthSession", "oauth_start", "oauth_poll",
    "oauth_callback", "oauth_callback_get", "import_credentials", "desktop_locations", "desktop_scan",
    "desktop_import", "fetch_models", "ensure_models", "model_for_account", "model_entries",
    "catalog_id_set", "models_meta",
    "invalidate_models", "refresh_models", "compact_guard_enabled", "build_chat_body", "RaccoonStream",
    "SESSION_ID_TTL", "SESSION_ID_CAP", "open_chat", "is_image_model", "clamp_image_size",
    "image_cost_points", "generate_image", "edit_image", "fetch_balance", "fetch_income_bills",
    "fetch_recent_bills", "fetch_daily_claim_state", "credit_detail", "checkin_account",
    "probe_daily_claim", "checkin",
    "upstream_timing_snapshot", "reset_upstream_timing", "upstream_pool_enabled",
    "upstream_pool_clear",
    "overview", "health", "invalidate_overview", "enable", "disable",
    "remove", "clear_cooldown", "set_note", "set_group", "set_weight",
    "set_reserve_credits", "set_disabled_models", "set_tasks_enabled", "test_account", "refresh_credits",
    "keepalive", "set_all", "apply_proxy_slots", "set_proxy_slot", "drop_missing_bindings",
]

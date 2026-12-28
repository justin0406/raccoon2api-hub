# -*- coding: utf-8 -*-
"""模型目录。

从 ``raccoon_client.py`` 的原有 ``# ----`` 分节机械搬移而来；行为与拆分前逐字等价。
跨模块的纯工具/常量直接 import；测试会 monkeypatch 或存在循环依赖的名字经
``raccoon_client`` 晚绑定读取，保持拆分前「单模块全局命名空间」下 monkeypatch 的语义。
"""

import os
import threading
import time

from raccoon_errors import RaccoonError, RaccoonServerError
from raccoon_base import (
    CATALOG_TTL, DEFAULTS, DEFAULT_MODEL, EP_CATALOG, IMAGE_ALIASES, IMAGE_MODEL_ID,
    MODEL_EXTRA_ALLOWED, _RACCOON_LEVEL_TO_EFFORT,
)
from raccoon_config import _pick_first_text, accounts_path
from raccoon_pool import _POOLS, _POOLS_LOCK


# ---------------------------------------------------------------------------
# 模型目录
# ---------------------------------------------------------------------------

def _as_float(val):
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _as_int(val):
    try:
        n = int(float(val))
        return n if n > 0 else 0
    except (TypeError, ValueError):
        return 0


def _raccoon_thinking_capability(params):
    """仅回传目录明确声明的原生档位；无声明不为模型编造能力。"""
    if not isinstance(params, dict) or not isinstance(params.get("raccoon_thinking"), dict):
        return None
    raw = params["raccoon_thinking"]
    supported = raw.get("supported")
    levels = raw.get("display_levels")
    if type(supported) is not bool or isinstance(levels, (str, bytes, dict)):
        return None
    if levels is not None and not isinstance(levels, (list, tuple)):
        return None
    efforts = []
    raw_levels = []
    seen_raw = set()
    for item in levels or ():
        value = item.get("value") if isinstance(item, dict) else item
        raw_level = str(value or "").strip().lower()
        if raw_level and raw_level not in seen_raw:
            seen_raw.add(raw_level)
            raw_levels.append(raw_level)
        effort = _RACCOON_LEVEL_TO_EFFORT.get(raw_level)
        if effort and effort not in efforts:
            efforts.append(effort)
    if not supported and not efforts:
        return None
    can_disable = raw.get("can_disable")
    if type(can_disable) is not bool:
        # 目录未声明是否可关闭时，有 off 才说明能关闭。
        can_disable = any(
            isinstance(item, dict)
            and str(item.get("value") or "").strip().lower() == "off"
            for item in levels or ()
        )
    default_effort = _RACCOON_LEVEL_TO_EFFORT.get(
        str(raw.get("default_level") or "").strip().lower()) if supported else None
    return {"efforts": efforts, "can_disable": can_disable,
            "default_effort": default_effort, "raw_levels": raw_levels}


def _provider_catalog_doc(models):
    """从已规整的目录条目提取思考能力元数据（只写本地缓存需要的字段）。"""
    metadata = {}
    for item in models or ():
        if not isinstance(item, dict):
            continue
        mid = str(item.get("id") or "").strip().lower()
        thinking = item.get("reasoning_capability")
        if not mid or not isinstance(thinking, dict):
            continue
        rmeta = {}
        if thinking.get("efforts"):
            rmeta["supportedEfforts"] = list(thinking["efforts"])
        if thinking.get("default_effort"):
            rmeta["defaultEffort"] = thinking["default_effort"]
        if "can_disable" in thinking:
            rmeta["canDisableThinking"] = bool(thinking["can_disable"])
        if thinking.get("raw_levels"):
            rmeta["rawLevels"] = list(thinking["raw_levels"])
        if rmeta:
            metadata[mid] = {
                "name": item.get("name") or mid,
                "supportsReasoning": bool(item.get("reasoning")),
                "reasoning": rmeta,
            }
    return {"metadata": metadata}


def _save_provider_catalog(accounts_dir, models):
    import raccoon_client as _rc
    if not accounts_dir:
        return
    doc = _provider_catalog_doc(models)
    if not doc["metadata"]:
        return
    try:
        _rc._atomic_write(os.path.join(accounts_path(accounts_dir), "provider-catalog.json"), doc)
    except (OSError, TypeError, ValueError):
        pass


def _normalize_catalog_entry(entry, category="", default_id=""):
    import raccoon_client as _rc
    if not isinstance(entry, dict):
        return None
    mid = _pick_first_text(entry, ("name", "model_name", "id"))
    if not mid:
        return None
    name = _pick_first_text(entry, ("display_name", "displayName", "title", "description")) or mid
    desc = _pick_first_text(entry, ("display_description", "displayDescription"))
    if desc == name:
        desc = ""
    is_default = bool(default_id and mid.lower() == str(default_id).strip().lower())
    params = entry.get("params") if isinstance(entry.get("params"), dict) else {}

    def pick_num(*keys):
        for k in keys:
            v = _as_int(entry.get(k))
            if v:
                return v
            if params:
                v = _as_int(params.get(k))
                if v:
                    return v
        return 0

    tags = [str(t).strip().lower() for t in (entry.get("tags") or []) if isinstance(t, str)]
    visible = entry.get("visible", True) is not False
    thinking = _raccoon_thinking_capability(params)
    credits = ""
    mult = _rc._as_float(entry.get("billing_multiplier"))
    if mult is not None and mult > 0:
        credits = "x%g" % mult
    b_status = str(entry.get("billing_status") or "").strip()
    free_note = str(entry.get("billing_status_note") or "").strip()
    base_credits = ""
    eff = _rc._as_float(entry.get("billing_effective_multiplier"))
    if b_status == "limited_free" or (eff is not None and eff == 0):
        base_credits = credits
        credits = "x0"
        b_status = b_status or "limited_free"
        if not free_note:
            for d in (entry.get("billing_discounts") or []):
                if isinstance(d, dict) and d.get("active", True) is not False:
                    n = _pick_first_text(d, ("name", "note", "title"))
                    if n:
                        free_note = n
                        break
            free_note = free_note or "限时免费"
    else:
        b_status = ""
    item = {
        "id": mid,
        "name": name,
        "description": desc,
        "is_default": is_default,
        "context_window": pick_num("context_window", "contextWindow"),
        "max_tokens": pick_num("max_tokens", "maxTokens", "max_output_tokens"),
        "reasoning": bool(thinking and thinking["efforts"]) or any(t in ("thinking", "reasoning") for t in tags),
        "vision": any(t in ("vision", "image", "vl") for t in tags),
        "credits": credits,
        "billing_status": b_status,
        "free_note": free_note,
        "base_credits": base_credits,
        "visible": visible,
        "category": category,
    }
    if thinking:
        item["reasoning_capability"] = thinking
    return item


def _parse_catalog(data):
    seen = set()
    out = []
    for cat in (data.get("categories") or []):
        if not isinstance(cat, dict):
            continue
        cat_name = _pick_first_text(cat, ("type", "name", "title"))
        cat_default = _pick_first_text(cat, ("default_model", "defaultModel"))
        for entry in (cat.get("models") or []):
            norm = _normalize_catalog_entry(entry, category=cat_name, default_id=cat_default)
            if norm and norm["id"].lower() not in seen:
                seen.add(norm["id"].lower())
                out.append(norm)
    if not out:
        for entry in (data.get("models") or []):
            norm = _normalize_catalog_entry(entry)
            if norm and norm["id"].lower() not in seen:
                seen.add(norm["id"].lower())
                out.append(norm)
    return out


def fetch_models(acct, cfg=None, timeout=20.0):
    import raccoon_client as _rc
    cfg = cfg or getattr(acct.pool, "config", DEFAULTS)
    headers = _rc._auth_headers(acct, cfg)
    data = _rc._json_http("GET", _rc.LLM_BASE + EP_CATALOG, headers=headers,
                      timeout=float(timeout), proxy=getattr(acct, "proxy", ""), unwrap=True)
    models = _parse_catalog(data)
    if not models:
        raise RaccoonServerError("小浣熊模型目录为空", status=502)
    with acct._models_lock:
        acct.models = models
        acct.models_fetched_at = time.time()
        accounts_dir = ((cfg.get("accounts_dir") if isinstance(cfg, dict) else "")
                        or getattr(getattr(acct, "pool", None), "accounts_dir", ""))
        _save_provider_catalog(accounts_dir, models)
    pool = getattr(acct, "pool", None)
    if pool is not None:
        pool.version = getattr(pool, "version", 0) + 1
    return models


def ensure_models(acct, cfg=None, force=False, timeout=15.0):
    cfg = cfg or getattr(acct.pool, "config", DEFAULTS)
    ttl = float(cfg.get("models_ttl_seconds", CATALOG_TTL))
    now = time.time()
    if not force and acct.models and (now - acct.models_fetched_at) < ttl:
        return acct.models
    with acct._models_lock:
        if not force and acct.models and (now - acct.models_fetched_at) < ttl:
            return acct.models
        return fetch_models(acct, cfg, timeout=timeout)


def model_for_account(requested, models):
    """按某账号自己的目录返回应发给上游的模型 id 拼写；None = 该号不接这个模型。

    - 账号目录为空（未知）：原样放行（保持历史兼容，resolve_model 也不拦）。
    - 精确命中：返回该账号目录里的规范拼写。
    - bare ↔ `-p` 互为别名：付费号目录模型带 `-p`、免费号不带，自动改写为对方拼写
      （官方 magpie-raccoon 0.1.39/0.1.40 modelFor）。上游对目录外模型不报错，
      会静默用账号默认模型回 200，所以该号两种拼写都没有时必须返回 None 拒派。
    - 默认模型 / 生图模型 / 内置额外放行模型：目录没有也原样放行。
    """
    asked = str(requested or "").strip()
    if not asked:
        return asked
    low = asked.lower()
    if (low == DEFAULT_MODEL.lower() or low == IMAGE_MODEL_ID.lower()
            or low in IMAGE_ALIASES or low in MODEL_EXTRA_ALLOWED):
        return asked
    ids = {}
    for item in models or ():
        mid = item.get("id") if isinstance(item, dict) else item
        if mid is None:
            continue
        key = str(mid).strip().lower()
        if key and key not in ids:
            ids[key] = str(mid).strip()
    if not ids:
        return asked
    if low in ids:
        return ids[low]
    other = low[:-2] if low.endswith("-p") else (low + "-p")
    if other in ids:
        return ids[other]
    return None


def _format_model_entry(item, now):
    vision = bool(item.get("vision"))
    reasoning = bool(item.get("reasoning"))
    inputs = ["text"] + (["image"] if vision else [])
    outputs = ["image"] if item.get("is_image") else ["text"]
    entry = {
        "id": item["id"],
        "object": "model",
        "created": now,
        "owned_by": "raccoon",
        "provider": "raccoon",
        "name": item.get("name") or item["id"],
        "visible": item.get("visible", True),
        "capabilities": {
            "vision": vision,
            "tool_calls": not item.get("is_image"),
            "reasoning": reasoning,
        },
        "supports_vision": vision,
        "supports_images": vision,
        "supports_reasoning": reasoning,
        "supports_tool_calls": not item.get("is_image"),
        "vision": vision,
        "multimodal": vision,
        "abilities": {"vision": vision, "functionCall": not item.get("is_image"),
                      "function_call": not item.get("is_image")},
        "input_modalities": inputs,
        "output_modalities": outputs,
        "modalities": {"input": inputs, "output": outputs},
        "architecture": {
            "input_modalities": inputs,
            "output_modalities": outputs,
            "modality": "+".join(inputs) + "->" + "+".join(outputs),
        },
    }
    ctx = int(item.get("context_window") or 0)
    out_tok = int(item.get("max_tokens") or 0)
    if ctx:
        entry["context_window"] = ctx
        entry["context_length"] = ctx
        entry["max_input_tokens"] = ctx
    if out_tok:
        entry["max_tokens"] = out_tok
        entry["max_output_tokens"] = out_tok
        entry["max_completion_tokens"] = out_tok
        entry["max_output"] = out_tok
    if item.get("credits"):
        entry["credits"] = item["credits"]
    if item.get("billing_status"):
        entry["billing_status"] = item["billing_status"]
    if item.get("free_note"):
        entry["free_note"] = item["free_note"]
    if item.get("base_credits"):
        entry["base_credits"] = item["base_credits"]
    if item.get("category"):
        entry["category"] = item["category"]
    capability = item.get("reasoning_capability") if isinstance(item.get("reasoning_capability"), dict) else None
    thinking = {**capability, "supported": reasoning} if capability and reasoning else None
    if thinking:
        if thinking.get("efforts"):
            entry["reasoning_efforts"] = list(thinking["efforts"])
        entry["reasoning_can_disable"] = thinking["can_disable"]
        if thinking.get("default_effort"):
            entry["reasoning_default_effort"] = thinking["default_effort"]
        entry["reasoning"] = {
            "supported": bool(entry["supports_reasoning"]),
            "supportedEfforts": list(thinking.get("efforts") or ()),
            "canDisableThinking": thinking["can_disable"],
            **({"defaultEffort": thinking["default_effort"]} if thinking.get("default_effort") else {}),
        }
    if item.get("description"):
        entry["description"] = item["description"]
    if item.get("is_default"):
        entry["is_default"] = True
    if item.get("fallback"):
        # 目录取不到时的兜底条目：数值是客户端内置档位，不是上游实测值
        entry["fallback"] = True
        entry["unverified"] = True
    return entry


def model_entries(config):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    per_account = []
    account_kinds = set()
    for acct in list(pool.accounts):
        if acct.disabled or acct.restricted():
            continue
        try:
            _rc._ensure_token(acct, config)
        except RaccoonError:
            pass
        try:
            models = _rc.ensure_models(acct, config, timeout=10.0)
        except RaccoonError:
            models = acct.models or []
        models = list(models or [])
        if models:
            per_account.append(models)
            account_kinds.add(
                "paid" if any(str(m.get("id") or "").lower().endswith("-p")
                              for m in models if isinstance(m, dict)) else "free")
    # 付费号目录模型带 `-p`、免费号不带：混合池并列会出现同一模型两份（x 与 x-p），
    # 统一按去后缀 id 只列一次（官方 magpie-raccoon listedModels mixed 口径）；
    # 单一种类账号时按上游原样列出。
    mixed = len(account_kinds) > 1
    merged = []
    seen = set()
    for models in per_account:
        for item in models:
            raw_id = str(item.get("id") or "")
            if not raw_id:
                continue
            list_id = raw_id[:-2] if (mixed and raw_id.lower().endswith("-p")) else raw_id
            key = list_id.lower()
            if key in seen:
                continue
            seen.add(key)
            entry = dict(item)
            entry["id"] = list_id
            merged.append(entry)
    if not merged:
        # 目录取不到时的兜底条目：180000/80000 是客户端内置档位，不是上游目录值，
        # 打上 fallback 标记，避免客户端把它当成实测能力。
        merged = [{
            "id": DEFAULT_MODEL,
            "name": "Raccoon Chat",
            "context_window": 180000,
            "max_tokens": 80000,
            "reasoning": True,
            "vision": True,
            "credits": "x1",
            "visible": True,
            "fallback": True,
        }]
    if not config.get("include_upstream_hidden", True):
        filtered = [m for m in merged if m.get("visible", True)]
        if filtered:
            merged = filtered
    if config.get("images_enabled", True) and IMAGE_MODEL_ID not in seen:
        merged.append({
            "id": IMAGE_MODEL_ID,
            "name": "Raccoon Image Gen",
            "is_image": True,
            "vision": False,
            "reasoning": False,
            "visible": True,
            "category": "image",
        })
    now = int(time.time())
    return [_format_model_entry(item, now) for item in merged]


def catalog_id_set(config):
    """已缓存模型目录的 id 集合（小写 frozenset）——供 resolve_model 每请求校验。

    只读账号内存里的 ``models``（不 ensure_models / 不 _ensure_token / 不触发自动签到），
    按 (pool 身份, pool.version, max(models_fetched_at)) 做进程内缓存：
    命中 O(1)，目录刷新/账号增删后自动失效，不会在 TTL 边界同步拉目录。
    """
    import raccoon_client as _rc
    accounts_dir = (config or {}).get("accounts_dir") or ""
    pool = _rc.pool_for(accounts_dir, trigger_auto=False)
    accounts = list(pool.accounts)
    key = (pool.version, max((a.models_fetched_at for a in accounts), default=0.0))
    cache_key = os.path.abspath(str(accounts_dir or "."))
    with _CATALOG_LOCK:
        hit = _CATALOG_CACHE.get(cache_key)
        if hit is not None and hit[0] is pool and hit[1] == key:
            return hit[2]
    ids = frozenset(
        str(item.get("id") or "").lower()
        for acct in accounts for item in (acct.models or [])
        if isinstance(item, dict) and item.get("id"))
    with _CATALOG_LOCK:
        if len(_CATALOG_CACHE) >= 16:
            _CATALOG_CACHE.clear()
        _CATALOG_CACHE[cache_key] = (pool, key, ids)
    return ids


def models_meta(config):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    stamps = [a.models_fetched_at for a in pool.accounts if a.models_fetched_at]
    return {
        "source": "raccoon",
        "fetched_at": max(stamps) if stamps else None,
        "stale": False,
        "accounts": len(pool.accounts),
    }


def invalidate_models():
    with _POOLS_LOCK:
        pools = list(_POOLS.values())
    for pool in pools:
        for acct in pool.accounts:
            acct.models = []
            acct.models_fetched_at = 0.0
        pool.version = getattr(pool, "version", 0) + 1


def refresh_models(config):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    for acct in list(pool.accounts):
        if acct.disabled or acct.restricted():
            continue
        try:
            _rc._ensure_token(acct, config)
            _rc.ensure_models(acct, config, force=True, timeout=15.0)
        except RaccoonError:
            pass
    entries = model_entries(config)
    return {"ok": True, "models": len(entries), "catalog": models_meta(config)}


# ---- 自「原分节」分节迁入 ----
_CATALOG_CACHE = {}


# ---- 自「原分节」分节迁入 ----
_CATALOG_LOCK = threading.Lock()

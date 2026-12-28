# -*- coding: utf-8 -*-
"""独立版设置层：settings.json 的原子读写 + 小浣熊用到的三组附加键。

从 workbuddy2api-hub 的 `wb_settings.py`（4721 行）里裁出本项目真正用到的部分：

- `load` / `save`：settings.json 读写（stat 缓存、原子写、损坏拒写 + `.bak`）
- `proxy_slots` / `set_proxy_slots`：出口代理槽（id 只增不复用）
- `model_reasoning_efforts` / `apply_model_reasoning_effort`：按模型配思考强度
- `checkin_delay_range` / `sample_checkin_delay`：批量签到/保活的账号间随机延时

配置键名与原仓保持一致，方便把旧 `settings.json` 直接搬过来（`raccoon` 子对象原样可用）。
仅依赖 Python 3.9+ 标准库。
"""

import hashlib
import json
import os
import random
import re
import secrets
import shutil
import threading
import urllib.parse

_LOCK = threading.RLock()
_LOAD_CACHE = {}
_LOAD_ERRORS = {}

MODEL_REASONING_EFFORTS_KEY = "model_reasoning_efforts"
MODEL_REASONING_LEVELS = frozenset((
    "none", "minimal", "low", "medium", "high", "xhigh", "max"))

CHECKIN_DELAY_MIN_KEY = "checkin_delay_min"
CHECKIN_DELAY_MAX_KEY = "checkin_delay_max"
CHECKIN_DELAY_MIN_DEFAULT = 3.0
CHECKIN_DELAY_MAX_DEFAULT = 8.0
CHECKIN_DELAY_MIN_CAP = 300.0
CHECKIN_DELAY_MAX_CAP = 600.0

_SLOT_ID_RE = re.compile(r"^slot-(\d+)$")

_BASE_DIR = os.path.dirname(os.path.abspath(__file__))


class SettingsCorrupt(RuntimeError):
    """settings.json 解析失败；调用方必须先人工修复，不能覆盖。"""


def accounts_dir():
    """数据根目录：`RACCOON_DATA_DIR` > `ACCOUNTS_DIR` > `<项目>/data`。"""
    return (os.environ.get("RACCOON_DATA_DIR")
            or os.environ.get("ACCOUNTS_DIR")
            or os.path.join(_BASE_DIR, "data"))


def settings_path(accounts_dir_):
    return os.path.join(accounts_dir_, "settings.json")


def _stat_key(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size)


def _probe_corruption(path):
    """无条件重解析一次当前文件；返回错误描述或 None。

    「损坏拒写」不能只在同进程先 `load()` 过时才生效：别的进程（或重启后的
    第一个写请求）必须也能发现文件已经坏了。文件极小，重解析的成本可以忽略。
    """
    try:
        with open(path, encoding="utf-8-sig") as fh:
            parsed = json.load(fh)
    except FileNotFoundError:
        return None
    except Exception as exc:
        return str(exc) or type(exc).__name__
    if not isinstance(parsed, dict):
        return "top-level JSON must be an object, got %s" % type(parsed).__name__
    return None


def load(accounts_dir_):
    """返回持久化的设置；全新安装返回空 dict。

    按数据目录的文件 stat 缓存；返回的是顶层副本，调用方可以随意改。
    """
    path = settings_path(accounts_dir_)
    key = _stat_key(path)
    cache = _LOAD_CACHE.get(path)
    with _LOCK:
        if key is not None and cache is not None and cache[0] == key:
            return dict(cache[1])
    data = {}
    err_msg = None
    missing = False
    try:
        # utf-8-sig 兼容 Windows 记事本写出的 BOM
        with open(path, encoding="utf-8-sig") as fh:
            parsed = json.load(fh)
        if isinstance(parsed, dict):
            data = parsed
        else:
            err_msg = "top-level JSON must be an object, got %s" % type(parsed).__name__
    except FileNotFoundError:
        missing = True
    except Exception as exc:
        err_msg = str(exc) or type(exc).__name__
    with _LOCK:
        if missing or err_msg is None:
            _LOAD_ERRORS.pop(path, None)
        else:
            _LOAD_ERRORS[path] = {"path": path, "error": err_msg, "backup": ""}
        if err_msg is None:
            _LOAD_CACHE[path] = (key, data)
        else:
            _LOAD_CACHE.pop(path, None)
    return dict(data)


def save(accounts_dir_, data):
    """原子写，崩溃不会留下半截文件；原文件损坏时拒绝覆盖并留 `.bak`。

    settings.json 里可能有代理口令（含 user:pass 的 URL），所以临时文件按 0600
    创建再原子替换：既不出现「先 0644 再 chmod」的窗口，也不会被同机其他用户读走。
    """
    with _LOCK:
        os.makedirs(accounts_dir_, exist_ok=True)
        path = settings_path(accounts_dir_)
        if os.path.exists(path):
            err_msg = _probe_corruption(path)
            if err_msg is not None:
                raise SettingsCorrupt(
                    "settings.json 解析失败 (%s)，已拒绝覆盖原文件；请先人工修复 %s"
                    % (err_msg, path))
            try:
                shutil.copy2(path, path + ".bak")
            except OSError:
                pass
        # 唯一临时名 + O_EXCL：固定 `settings.json.tmp` 会被并发 save 互相 O_TRUNC，
        # 也可能踩到遗留的 0644 文件；现在每次都用 pid/tid/随机后缀新建自己的 0600 临时文件。
        tmp = "%s.tmp.%d.%d.%s" % (path, os.getpid(), threading.get_ident(),
                                   secrets.token_hex(6))
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        _fsync_dir(accounts_dir_)
        # 写完主动失效：不依赖 mtime 精度（FAT 只有 2s）
        _LOAD_CACHE.pop(path, None)
        _LOAD_ERRORS.pop(path, None)
        return path


def _fsync_dir(folder):
    """把目录项也落盘：os.replace 之后掉电不至于丢文件。"""
    try:
        dfd = os.open(folder, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)


# ---------------------------------------------------------------------------
# 按模型配思考强度
# ---------------------------------------------------------------------------

def _clean_model_reasoning_rule(model, rule):
    if not isinstance(model, str) or not model.strip():
        raise ValueError("model_reasoning_efforts keys must be nonempty model IDs")
    if not isinstance(rule, dict) or set(rule) - {"effort", "override"}:
        raise ValueError("model reasoning rules must contain effort and optional override")
    effort = rule.get("effort")
    override = rule.get("override", False)
    if not isinstance(effort, str) or not isinstance(override, bool):
        raise ValueError("model reasoning effort must be a string and override a boolean")
    effort = effort.strip().lower()
    if effort and effort not in MODEL_REASONING_LEVELS:
        raise ValueError("unsupported model reasoning effort: " + effort)
    return model.strip().lower(), {"effort": effort, "override": override}


def model_reasoning_efforts(accounts_dir_):
    """读出可用的模型规则；手改 settings.json 里的坏条目直接忽略。"""
    raw = load(accounts_dir_).get(MODEL_REASONING_EFFORTS_KEY)
    rules = {}
    if isinstance(raw, dict):
        for model, rule in raw.items():
            try:
                model, rule = _clean_model_reasoning_rule(model, rule)
            except ValueError:
                continue
            if rule["effort"]:
                rules[model] = rule
    return rules


def set_model_reasoning_efforts(accounts_dir_, raw):
    """原子合并一份补丁；effort 为空的条目表示删除该模型规则。"""
    if not isinstance(raw, dict):
        raise ValueError("model_reasoning_efforts must be an object")
    patch = {}
    for model, rule in raw.items():
        model, rule = _clean_model_reasoning_rule(model, rule)
        if model in patch:
            raise ValueError("duplicate model reasoning rule: " + model)
        patch[model] = rule
    with _LOCK:
        data = load(accounts_dir_)
        rules = model_reasoning_efforts(accounts_dir_)
        for model, rule in patch.items():
            if rule["effort"]:
                rules[model] = rule
            else:
                rules.pop(model, None)
        data[MODEL_REASONING_EFFORTS_KEY] = rules
        save(accounts_dir_, data)
    return rules


def has_explicit_reasoning(payload):
    # 原生思考档位优先于普通推理参数，不能被默认规则降成只有开关。
    if str(payload.get("raccoon_thinking_level") or "").strip():
        return True
    thinking = payload.get("thinking")
    return (any(key in payload for key in ("reasoning_effort", "reasoningEffort", "reasoning"))
                or isinstance(payload.get("enable_thinking"), (bool, int, str))
                or bool(payload.get("thinking")))


def has_standard_reasoning(payload):
    return any(payload.get(key) is not None for key in ("reasoning_effort", "reasoningEffort", "reasoning")
               if payload.get(key) not in ("", {}, []))


def apply_model_reasoning_effort(payload, model, *, accounts_dir=None):
    """按模型规则注入/覆盖标准档位；返回生效的档位或 None。"""
    if not accounts_dir or not model:
        return None
    rule = model_reasoning_efforts(accounts_dir).get(str(model).strip().lower())
    if not rule:
        return None
    native_thinking = (
        isinstance(payload.get("extra_body"), dict)
        and isinstance(payload["extra_body"].get("thinking"), dict)
    )
    if not rule["override"] and has_explicit_reasoning(payload):
        return None
    effort = rule["effort"]
    if rule["override"] and payload.get("raccoon_thinking_level"):
        return None
    if not rule["override"] and payload.get("raccoon_thinking_level"):
        return None
    if not rule["override"] and native_thinking and not has_standard_reasoning(payload):
        if payload["extra_body"]["thinking"].get("type") == "enabled":
            return None
        # 只有原生开关没有标准档位：规则替换禁用值，保留调用者主动开启的直通开关。
        payload["raccoon_thinking_level"] = "off" if effort == "none" else {
            "minimal": "level_1", "low": "level_1", "medium": "level_3",
            "high": "level_5", "xhigh": "level_5", "max": "level_5",
        }[effort]
        return effort
    payload["reasoning_effort"] = effort
    if rule["override"]:
        # 只清标准开关别名，保留 extra_body 的内容。
        for key in ("raccoon_thinking_level", "reasoningEffort", "reasoning", "thinking", "enable_thinking"):
            payload.pop(key, None)
    return effort


# ---------------------------------------------------------------------------
# 批量签到 / 保活的账号间延时
# ---------------------------------------------------------------------------

def _parse_delay_float(raw, cap):
    if isinstance(raw, bool):
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    if val != val or val < 0.0 or val > cap:
        return None
    return val


def checkin_delay_range(accounts_dir_):
    """账号间随机延时区间（秒），默认 (3.0, 8.0)；0 = 不延时。"""
    data = load(accounts_dir_)
    lo = _parse_delay_float(data.get(CHECKIN_DELAY_MIN_KEY), CHECKIN_DELAY_MIN_CAP)
    hi = _parse_delay_float(data.get(CHECKIN_DELAY_MAX_KEY), CHECKIN_DELAY_MAX_CAP)
    if lo is None:
        lo = CHECKIN_DELAY_MIN_DEFAULT
    if hi is None:
        hi = max(CHECKIN_DELAY_MAX_DEFAULT, lo)
    if hi < lo:
        hi = lo
    return (lo, hi)


def set_checkin_delay_range(accounts_dir_, min_sec, max_sec):
    lo = _parse_delay_float(min_sec, CHECKIN_DELAY_MIN_CAP)
    if lo is None:
        raise ValueError("checkin_delay_min must be a number between 0 and %g"
                         % CHECKIN_DELAY_MIN_CAP)
    hi = _parse_delay_float(max_sec, CHECKIN_DELAY_MAX_CAP)
    if hi is None:
        raise ValueError("checkin_delay_max must be a number between 0 and %g"
                         % CHECKIN_DELAY_MAX_CAP)
    if hi < lo:
        hi = lo
    with _LOCK:
        data = load(accounts_dir_)
        data[CHECKIN_DELAY_MIN_KEY] = lo
        data[CHECKIN_DELAY_MAX_KEY] = hi
        save(accounts_dir_, data)
    return (lo, hi)


def sample_checkin_delay(accounts_dir_):
    lo, hi = checkin_delay_range(accounts_dir_)
    if hi <= 0.0:
        return 0.0
    if hi <= lo:
        return lo
    return random.uniform(lo, hi)


# ---------------------------------------------------------------------------
# 出口代理槽
# ---------------------------------------------------------------------------

def _split_host_port(text, url):
    host, sep, port = str(text or "").rpartition(":")
    if (not sep or not host or not port.isdigit()
            or any(ch in host for ch in "@/?# \t")):
        raise ValueError("无法解析代理地址 %s：主机与端口必须写成 host:port" % url)
    return host, port


def normalize_proxy_url(url):
    """把用户/供应商写的代理统一成 `scheme://[user:pass@]host:port`。

    只接受三种形态，凭据一律 `quote()`（口令里的 `:` / `@` 不会再把地址拼错）：

    - `user:pass@host:port`（按最后一个 `@` 切，口令里可以含 `:` / `@`）
    - `host:port:user:pass`（供应商格式；口令里不能有 `:`）
    - `host:port`（无凭据）

    scheme 原样保留（`http` / `https` / `socks5` / `socks5h`，缺省 `http`）。
    解析不出来就抛 `ValueError`，绝不静默拼出一个错误地址。
    """
    raw = str(url or "").strip()
    if not raw:
        return ""
    scheme = "http"
    if "://" in raw:
        s, _, rest = raw.partition("://")
        scheme = s.strip().lower() or "http"
        raw = rest.strip()
    if not raw:
        raise ValueError("代理地址缺少主机：%s" % url)
    if "@" in raw:
        userinfo, _, hostpart = raw.rpartition("@")
        user, colon, password = userinfo.partition(":")
        if not colon or not user or not password:
            raise ValueError("代理凭据必须写成 user:pass@host:port：%s" % url)
        host, port = _split_host_port(hostpart, url)
        return "%s://%s:%s@%s:%s" % (scheme, _quote_proxy_part(user),
                                     _quote_proxy_part(password), host, port)
    if raw.startswith("["):
        # IPv6 字面量：[::1]:1080
        host, port = _split_host_port(raw, url)
        return "%s://%s:%s" % (scheme, host, port)
    parts = raw.split(":")
    if len(parts) == 4 and parts[1].isdigit():
        host, port, user, password = parts
        if not user or not password:
            raise ValueError("代理凭据必须写成 host:port:user:pass：%s" % url)
        return "%s://%s:%s@%s:%s" % (scheme, _quote_proxy_part(user),
                                     _quote_proxy_part(password), host, port)
    if len(parts) == 2:
        host, port = _split_host_port(raw, url)
        return "%s://%s:%s" % (scheme, host, port)
    raise ValueError("无法解析代理地址 %s：请改用 user:pass@host:port 形态" % url)


PROXY_TEMPLATE_PLACEHOLDERS = ("{uid}", "{session}")


def sticky_session_token(seed):
    """Deterministic 12-char lowercase hex token for sticky proxy sessions.

    Matches upstream workbuddy2api-hub (sha256("wb-sticky:" + seed)[:12]):
    lowercase hex avoids delimiter collisions on residential proxy pools and
    never puts the raw account uid into a third-party proxy username.
    """
    raw = str(seed or "").strip() or "probe"
    return hashlib.sha256(("wb-sticky:" + raw).encode("utf-8")).hexdigest()[:12]


def _split_proxy_userinfo(url):
    """Split proxy URL into scheme://, userinfo, and the '@host...' suffix."""
    text = str(url or "").strip()
    scheme_end = text.find("://")
    if scheme_end < 0:
        return None
    rest = text[scheme_end + 3:]
    slash = rest.find("/")
    authority = rest[:slash] if slash >= 0 else rest
    at = authority.rfind("@")
    if at < 0:
        return None
    return text[:scheme_end + 3], authority[:at], rest[at:]


def is_proxy_template(url):
    """Whether a proxy URL carries {uid} or {session} inside its userinfo."""
    parts = _split_proxy_userinfo(url)
    if not parts:
        return False
    userinfo = parts[1]
    return (any(ph in userinfo for ph in PROXY_TEMPLATE_PLACEHOLDERS)
            or bool(re.search(r"%7(b|B)(uid|session)%7(d|D)", userinfo)))


def resolve_proxy_url(url, uid="", session_seed=""):
    """Expand {uid}/{session} inside proxy userinfo; static URLs unchanged.

    Placeholders are expanded ONLY before '@' so a template can never mutate
    scheme, host, or port. Both literal "{uid}" and percent-encoded "%7Buid%7D"
    forms are accepted (older slots saved before placeholder preservation).
    """
    raw = str(url or "").strip()
    parts = _split_proxy_userinfo(raw)
    if not parts:
        return raw
    prefix, userinfo, suffix = parts
    if not is_proxy_template(raw):
        return raw
    seed = str(uid or "").strip() or str(session_seed or "").strip() or "probe"
    token = sticky_session_token(seed)
    resolved_user = userinfo
    for ph in PROXY_TEMPLATE_PLACEHOLDERS:
        resolved_user = resolved_user.replace(ph, token)
    for name in ("uid", "session"):
        resolved_user = re.sub(
            r"%%7(b|B)%s%%7(d|D)" % name, token, resolved_user)
    return prefix + resolved_user + suffix


def _quote_proxy_part(part):
    """url-quote a proxy user/password while keeping {uid}/{session} readable."""
    quoted = urllib.parse.quote(part, safe="")
    for name in ("uid", "session"):
        enc = urllib.parse.quote("{%s}" % name, safe="")
        quoted = quoted.replace(enc, "{%s}" % name)
    return quoted


PROXY_MASK = "***"


def mask_proxy_url(url):
    """给浏览器看的代理地址：有 userinfo 时把口令换成 `***`。

    `/admin/state` 不能再把完整代理 URL（含 user:pass）回传给面板；面板只有在
    用户重新输入完整地址时才会提交明文（见网关 `_merge_masked_slots`）。
    """
    raw = str(url or "").strip()
    if not raw:
        return ""
    scheme, sep, rest = raw.partition("://")
    if not sep:
        scheme, rest = "", raw
    userinfo, at, hostpart = rest.rpartition("@")
    if not at:
        return raw
    user, colon, _password = userinfo.partition(":")
    if not colon:
        return "%s://%s@%s" % (scheme, user, hostpart) if sep else "%s@%s" % (user, hostpart)
    masked = "%s:%s@%s" % (user, PROXY_MASK, hostpart)
    return ("%s://%s" % (scheme, masked)) if sep else masked


def _next_slot_id(existing):
    highest = 0
    for entry in existing:
        match = _SLOT_ID_RE.match(str(entry.get("id") or ""))
        if match:
            highest = max(highest, int(match.group(1)))
    return "slot-%d" % (highest + 1)


def _clean_slot_entry(entry, fallback_id="", strict=False):
    if not isinstance(entry, dict):
        return None
    try:
        url = normalize_proxy_url(entry.get("url"))
    except ValueError:
        if strict:
            raise
        # 读路径：历史遗留的畸形地址原样保留，不能让 /admin/state 整个崩掉
        url = str(entry.get("url") or "").strip()
    if not url:
        return None
    slot_id = str(entry.get("id") or "").strip() or fallback_id
    try:
        probed_at = int(entry.get("probed_at") or 0)
    except (TypeError, ValueError):
        probed_at = 0
    raw_max = entry.get("max_accounts")
    max_accounts = 0
    if raw_max is not None and not isinstance(raw_max, bool):
        try:
            if isinstance(raw_max, float) and not raw_max.is_integer():
                raise ValueError("not an integer")
            parsed_max = (int(raw_max.strip())
                          if isinstance(raw_max, str) else int(raw_max))
            if parsed_max > 0:
                max_accounts = min(parsed_max, 10000)
        except (TypeError, ValueError):
            max_accounts = 0
    return {
        "id": slot_id,
        "name": str(entry.get("name") or "").strip(),
        "url": url,
        "enabled": entry.get("enabled", True) is not False,
        "ip": str(entry.get("ip") or "").strip(),
        "probed_at": probed_at,
        "max_accounts": max_accounts,
    }


def _slot_seq(data):
    try:
        return int(data.get("proxy_slot_seq") or 0)
    except Exception:
        return 0


def proxy_slots(accounts_dir_):
    """按存储顺序返回全部代理槽。"""
    data = load(accounts_dir_)
    stored = data.get("proxy_slots")
    if not isinstance(stored, list):
        return []
    out, seen = [], set()
    for raw in stored:
        entry = _clean_slot_entry(raw)
        if entry and entry["url"] not in seen:
            seen.add(entry["url"])
            if not entry["id"]:
                entry["id"] = _next_slot_id(out)
            out.append(entry)
    return out


def set_proxy_slots(accounts_dir_, slots):
    """整体替换槽位表，返回落盘后的列表。

    id 取自只增不减的计数器：账号持久化的是 id，复用被释放的 id 会把老账号
    静默指到新槽位的出口 IP 上。
    """
    with _LOCK:
        data = load(accounts_dir_)
        stored = data.get("proxy_slots")
        stored = stored if isinstance(stored, list) else []

        seq = _slot_seq(data)
        for entry in list(stored) + list(slots or []):
            if not isinstance(entry, dict):
                continue
            match = _SLOT_ID_RE.match(str(entry.get("id") or ""))
            if match:
                seq = max(seq, int(match.group(1)))
        seq = max(seq, len(stored))

        cleaned, seen = [], set()
        for raw in slots or []:
            entry = _clean_slot_entry(raw, strict=True)
            if not entry or entry["url"] in seen:
                continue
            seen.add(entry["url"])
            if not entry["id"]:
                seq += 1
                entry["id"] = "slot-%d" % seq
            cleaned.append(entry)

        data["proxy_slots"] = cleaned
        data["proxy_slot_seq"] = seq
        save(accounts_dir_, data)
    return cleaned

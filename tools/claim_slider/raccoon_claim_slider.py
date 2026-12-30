#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Prototype: claim Raccoon daily points through the official web page.

Experimental, standalone tool. It is NOT imported by the gateway and NOT copied
into the gateway Docker image (Dockerfile only copies top-level *.py). It needs
Python Playwright + a Chromium build:

    python3 -m playwright install chromium

Flow (official UI, no self-injected captcha SDK):
  1. open https://xiaohuanxiong.com/work/home with the account token cookies;
  2. click the page's own "领取积分" entry so the official JS runs
     prepare -> Aliyun CAPTCHA V2 (SceneId 1pkmy0x3 / prefix hk1r5l) -> daily-claim;
  3. when the official slide-to-right-edge widget appears, drag it with a
     human-like mouse trajectory (bounded retries + refresh);
  4. confirm the result from setting_info / income bills (daily_grant, points>0,
     Beijing date), never from a popup alone.

The token is read from --account-file / --token-file / stdin JSON / env and is
never printed. Only same-origin official endpoints are called. No third-party
captcha service, no captcha_param extraction, no request signing.
"""
import argparse
import datetime
import json
import math
import os
import random
import sys
import time

DEFAULT_ORIGIN = "https://xiaohuanxiong.com"
HOME_PATH = "/work/home"
BEIJING = datetime.timezone(datetime.timedelta(hours=8))


def log(msg):
    sys.stderr.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), msg))
    sys.stderr.flush()


def beijing_today():
    return datetime.datetime.now(BEIJING).strftime("%Y-%m-%d")


def build_context_cookies(token, org=""):
    """Official-page cookies: token pair + office_identity=personal (missing it
    leaves the page logged out and the slider fails 1000201; plugins#3043)."""
    cookies = []
    for name in ("xhx_token", "raccoon_token"):
        cookies.append({
            "name": name, "value": token, "domain": ".xiaohuanxiong.com",
            "path": "/", "secure": True, "sameSite": "Lax",
        })
    org = str(org or "").strip()
    if org and org != "personal":
        cookies.append({
            "name": "raccoon_org", "value": org, "domain": ".xiaohuanxiong.com",
            "path": "/", "secure": True, "sameSite": "Lax",
        })
    else:
        cookies.append({
            "name": "office_identity", "value": "personal",
            "domain": ".xiaohuanxiong.com", "path": "/", "secure": True,
            "sameSite": "Lax",
        })
    return cookies


def needs_terms_page(url, consent_present=False):
    """True when the official page redirected to the RaccoonWork terms page.
    The user must accept once by hand; the script never ticks/submits it."""
    return "/agreement" in str(url or "") or bool(consent_present)


def load_credentials(args):
    token = org = uid = ""
    if args.account_file:
        with open(args.account_file, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        token = str(doc.get("access_token") or doc.get("token") or "")
        org = str(doc.get("org") or doc.get("org_code") or "")
        uid = str(doc.get("uid") or "")
    elif args.token_file:
        with open(args.token_file, "r", encoding="utf-8") as fh:
            token = fh.read().strip()
    elif args.stdin_json or not sys.stdin.isatty():
        raw = sys.stdin.read()
        if raw.strip():
            doc = json.loads(raw)
            token = str(doc.get("access_token") or doc.get("token") or "")
            org = str(doc.get("org") or "")
            uid = str(doc.get("uid") or "")
    token = (token or os.environ.get("RACCOON_TOKEN") or "").strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    return token, org, uid


def _bill_day(item):
    raw = item.get("created_at") or item.get("grant_at") or ""
    if not isinstance(raw, str) or len(raw) < 10:
        return raw[:10] if isinstance(raw, str) else ""
    try:
        s = raw.replace("Z", "+00:00")
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.astimezone(BEIJING)
        return dt.strftime("%Y-%m-%d")
    except Exception:
        return raw[:10]


def _grant_total(items, today):
    """Sum positive daily_grant bills for today's Beijing date."""
    total = 0
    rows = []
    for it in items or ():
        if not isinstance(it, dict):
            continue
        kind = it.get("biz_type")
        name = it.get("event_name") or ""
        is_grant = kind == "daily_grant" or (kind is None and name == "每日积分发放")
        if not is_grant or _bill_day(it) != today:
            continue
        try:
            pts = int(it.get("points") or 0)
        except Exception:
            pts = 0
        if pts > 0:
            total += pts
            rows.append({"points": pts, "created_at": str(it.get("created_at") or ""),
                         "grant_at": str(it.get("grant_at") or "")})
    return total, rows


def _claim_business_day(claim):
    """daily_point_claim 业务日（北京时间 YYYY-MM-DD）；无法判定返回 ""。"""
    if not isinstance(claim, dict):
        return ""
    ts = claim.get("business_date_timestamp")
    if ts is not None and not isinstance(ts, bool):
        try:
            num = float(ts)
        except (TypeError, ValueError):
            num = 0.0
        if num > 0:
            if num > 1e12:
                num /= 1000.0
            try:
                return datetime.datetime.fromtimestamp(num, BEIJING).strftime("%Y-%m-%d")
            except (OverflowError, OSError, ValueError):
                pass
    raw = str(claim.get("business_date") or "").strip()
    if len(raw) >= 10:
        return raw[:10]
    return ""


def _parse_claim_response(url, status, payload):
    """Parse one daily-claim XHR into the compact record used by ClaimRun."""
    payload = payload if isinstance(payload, dict) else {}
    url_text = str(url or "")
    kind = "prepare" if url_text.split("?")[0].rstrip("/").endswith("/prepare") else "claim"
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    rec = {
        "kind": kind,
        "http": status,
        "code": payload.get("code"),
        "biz": payload.get("biz_code"),
        "message": str(payload.get("message") or payload.get("msg") or "")[:120],
    }
    if data:
        rec["data"] = {k: data.get(k) for k in
                       ("status", "granted_points", "available_points", "points") if k in data}
    return rec


def _terminal_claim(responses):
    """First claim-side response with a terminal business code (0/1000204/1000205)."""
    for row in responses or ():
        if not isinstance(row, dict):
            continue
        if row.get("kind", "claim") != "claim":
            continue
        if row.get("code") in (0, 1000204, 1000205):
            return row
    return None


def _decide_claim_outcome(claim_responses, after, bills_after, fallback_points=None,
                          today=None):
    """Protocol verdict for the final daily-claim state (pure; mirrors run()).

    credit 只取「账单实到账」或「响应里真实 granted_points」；fallback_points
    （领取前的待领面额）仅保留入参兼容，绝不充当已入账金额。setting_info 的
    claimed 需 enabled 未禁用且业务日为今日（字段缺失时按旧行为放行）。
    """
    del fallback_points  # 不拿待领面额虚报已到账
    after = after if isinstance(after, dict) else {}
    bills_after = bills_after if isinstance(bills_after, dict) else {}
    claims = [row for row in (claim_responses or ())
              if isinstance(row, dict) and row.get("kind", "claim") == "claim"]
    last = claims[-1] if claims else None
    try:
        after_bills = int(bills_after.get("grant_points_today", 0) or 0)
    except (TypeError, ValueError):
        after_bills = 0
    if after_bills < 0:
        after_bills = 0
    day = str(today or after.get("today") or beijing_today())
    after_day = _claim_business_day(after)
    after_claim_ok = (after.get("status") == "claimed"
                      and after.get("enabled") is not False
                      and (not after_day or after_day == day))
    code = (last or {}).get("code")
    dd = (last or {}).get("data") if isinstance((last or {}).get("data"), dict) else {}
    try:
        granted = int(dd.get("granted_points") or 0)
    except (TypeError, ValueError):
        granted = 0
    if granted < 0:
        granted = 0
    if code == 0:
        if granted > 0:
            return {"outcome": "claimed", "ok": True, "credit": granted,
                    "message": "今日积分 +%d" % granted}
        if after_bills > 0:
            return {"outcome": "claimed", "ok": True, "credit": after_bills,
                    "message": "今日积分 +%d" % after_bills}
        status = str(dd.get("status") or "").strip().lower()
        if after_claim_ok or status in ("claimed", "success", "ok", "done"):
            return {"outcome": "claimed", "ok": True, "credit": 0,
                    "message": "领取成功（金额未经账单确认）"}
        return {"outcome": "processing",
                "message": "领取响应未确认（code=0 但金额/状态缺失），请稍后回读"}
    if code == 1000204:
        message = "今日已领取" if after_bills > 0 else "今日已领取（金额未经账单确认）"
        return {"outcome": "done", "ok": True, "already": True,
                "credit": after_bills, "message": message}
    if code == 1000205:
        if after_bills > 0:
            return {"outcome": "claimed", "ok": True, "credit": after_bills,
                    "message": "处理中后已到账 +%d" % after_bills}
        return {"outcome": "processing", "message": "领取处理中，需稍后回读"}
    if after_bills > 0:
        return {"outcome": "claimed", "ok": True, "credit": after_bills,
                "message": "账单已入账 +%d" % after_bills}
    if after_claim_ok:
        return {"outcome": "claimed", "ok": True, "credit": 0,
                "message": "setting_info 显示已领取（金额未经账单确认）"}
    last_msg = (last or {}).get("message") or ""
    if code in (1000203, 1000207):
        return {"outcome": "token_expired",
                "message": "领取票据已过期（%s），请重新发起领取" % code}
    if code in (1000202, 1000206, 1000208):
        # 1000208：领取服务繁忙或暂不可用（liaoshaohua123/dsh-raccoon、L0NE-6
        # /Raccoon-Daily 交叉记录），不是验证码失败也不是票据过期，可稍后重试。
        return {"outcome": "retryable",
                "message": "领取暂未成功（%s，可稍后重试）：%s" % (code, last_msg or "无响应")}
    if code == 1000201:
        return {"outcome": "captcha", "message": "滑块验证未通过 (1000201)"}
    return {"outcome": "failed",
            "message": "领取未确认：%s" % (last_msg or "无响应")}


class PageApi:
    """Same-origin API calls executed inside the browser page (shares proxy/cookies)."""

    def __init__(self, page, token):
        self.page = page
        self.token = token

    def call(self, method, path, body=None, timeout_ms=20000):
        return self.page.evaluate(
            """async ({method, path, body, token, timeoutMs}) => {
                const ctl = new AbortController();
                const timer = setTimeout(() => ctl.abort(), timeoutMs);
                try {
                    const headers = {
                        'Accept': 'application/json',
                        'X-Raccoon-Language': 'zh',
                        'Authorization': 'Bearer ' + token,
                    };
                    if (body !== null && body !== undefined) {
                        headers['Content-Type'] = 'application/json';
                    }
                    const r = await fetch(path, {
                        method, credentials: 'include', headers,
                        body: body === null || body === undefined ? undefined : JSON.stringify(body),
                        signal: ctl.signal,
                    });
                    const text = await r.text();
                    let j = null;
                    try { j = JSON.parse(text); } catch (e) { j = {_raw: text.slice(0, 300)}; }
                    return {status: r.status, json: j};
                } catch (e) {
                    return {status: 0, error: String(e).slice(0, 200), json: null};
                } finally {
                    clearTimeout(timer);
                }
            }""",
            {"method": method, "path": path, "body": body, "token": self.token,
             "timeoutMs": timeout_ms},
        )

    def setting_info(self):
        res = self.call("GET", "/api/web/office/v3/setting_info")
        j = res.get("json") if isinstance(res.get("json"), dict) else {}
        data = j.get("data") if isinstance(j.get("data"), dict) else {}
        claim = data.get("daily_point_claim") if isinstance(data.get("daily_point_claim"), dict) else {}
        return {
            "http": res.get("status"), "code": j.get("code"),
            "error": res.get("error"),
            "enabled": claim.get("enabled") is True,
            "status": str(claim.get("status") or ""),
            "points": claim.get("points"),
            "available_points": data.get("available_points"),
            "business_date_timestamp": claim.get("business_date_timestamp"),
            "business_date": str(claim.get("business_date") or ""),
        }

    def _bills_get(self, path):
        res = self.call("GET", path)
        j = res.get("json") if isinstance(res.get("json"), dict) else {}
        data = j.get("data") if isinstance(j.get("data"), dict) else {}
        items = data.get("items") if isinstance(data.get("items"), list) else []
        code = j.get("code")
        ok = res.get("status") == 200 and code in (0, None, "0")
        return ok, res, j, items

    def bills_today(self, today):
        paths = ("/api/web/points/v1/bills?paging.limit=100&type=income",
                 "/api/web/points/v2/bills?paging.limit=100&type=income")
        ok, res, j, items = self._bills_get(paths[0])
        if not ok:
            ok2, res2, j2, items2 = self._bills_get(paths[1])
            if ok2:
                res, j, items = res2, j2, items2
        total, rows = _grant_total(items, today)
        return {"http": res.get("status"), "code": j.get("code"), "error": res.get("error"),
                "grant_points_today": total, "grant_rows": rows}


def inspect_page(page, origin):
    info = page.evaluate(
        """() => {
            const vis = (e) => {
                if (!e) return false;
                const r = e.getBoundingClientRect();
                const cs = getComputedStyle(e);
                return r.width > 0 && r.height > 0 && cs.display !== 'none'
                    && cs.visibility !== 'hidden' && Number(cs.opacity) !== 0;
            };
            const matches = [];
            for (const el of document.querySelectorAll('button, a, [role=button], div, span')) {
                const own = Array.from(el.childNodes)
                    .filter(n => n.nodeType === 3).map(n => n.textContent.trim()).join('');
                const text = own || (el.children.length === 0 ? (el.textContent || '').trim() : '');
                if (!text || text.length > 30) continue;
                if (text.includes('领取积分') || text.includes('我知道了') || text === '积分') {
                    const r = el.getBoundingClientRect();
                    matches.push({tag: el.tagName, text, role: el.getAttribute('role') || '',
                                  cls: String(el.className || '').slice(0, 60),
                                  visible: vis(el), x: Math.round(r.x), y: Math.round(r.y),
                                  w: Math.round(r.width), h: Math.round(r.height)});
                }
            }
            return {
                url: location.href, title: document.title,
                bodyText: (document.body ? document.body.innerText : '').slice(0, 1200),
                matches: matches.slice(0, 30),
                hasSlider: !!document.getElementById('aliyunCaptcha-sliding-slider'),
            };
        }"""
    )
    log("inspect: url=%s title=%r" % (info.get("url"), info.get("title")))
    for m in info.get("matches") or []:
        log("match: %s" % json.dumps(m, ensure_ascii=False))
    return info


SLIDER_JS = """() => {
    const vis = (e) => {
        if (!e) return false;
        const r = e.getBoundingClientRect();
        const cs = getComputedStyle(e);
        return r.width > 0 && r.height > 0 && cs.display !== 'none'
            && cs.visibility !== 'hidden' && Number(cs.opacity) !== 0;
    };
    const rect = (e) => {
        const r = e.getBoundingClientRect();
        return {x: r.x, y: r.y, w: r.width, h: r.height, right: r.right, bottom: r.bottom};
    };
    const s = document.getElementById('aliyunCaptcha-sliding-slider');
    if (!vis(s)) return {visible: false};
    const w = document.getElementById('aliyunCaptcha-sliding-wrapper');
    const t = document.getElementById('aliyunCaptcha-sliding-text-box');
    const b = document.getElementById('aliyunCaptcha-sliding-body');
    return {
        visible: true,
        slider: rect(s),
        wrapper: vis(w) ? rect(w) : null,
        track: vis(t) ? rect(t) : null,
        body: vis(b) ? rect(b) : null,
        refreshVisible: vis(document.getElementById('aliyunCaptcha-sliding-refresh')),
    };
}"""


def slider_state(page):
    try:
        return page.evaluate(SLIDER_JS)
    except Exception:
        return {"visible": False}


def popup_text(page):
    try:
        return page.evaluate(
            "() => (document.getElementById('aliyunCaptcha-window-popup')"
            "||document.getElementById('aliyunCaptcha-window')||{}).innerText||''")
    except Exception:
        return ""


def warm_up_mouse(page, count=4):
    viewport = page.viewport_size or {"width": 1366, "height": 900}
    for _ in range(count):
        page.mouse.move(
            random.uniform(200, viewport["width"] - 150),
            random.uniform(120, viewport["height"] - 150),
            steps=random.randint(8, 16),
        )
        time.sleep(random.uniform(0.04, 0.11))


def _slider_drag_plan(geom, viewport, rng=None):
    """从录播的 DOM 几何（slider/wrapper/track）计算拖动起点/终点（纯函数）。"""
    rng = rng or random
    if not isinstance(geom, dict) or geom.get("visible") is False:
        return None
    s = geom.get("slider")
    if not isinstance(s, dict) or any(
            not isinstance(s.get(k), (int, float)) for k in ("x", "y", "w", "h")):
        return None
    viewport = viewport if isinstance(viewport, dict) else {"width": 1366, "height": 900}
    width = viewport.get("width", 1366)
    wrapper = geom.get("wrapper") if isinstance(geom.get("wrapper"), dict) else None
    track = geom.get("track") if isinstance(geom.get("track"), dict) else None
    start_x = s["x"] + s["w"] * rng.uniform(0.50, 0.58)
    start_y = s["y"] + s["h"] * rng.uniform(0.50, 0.58)
    if wrapper and isinstance(wrapper.get("right"), (int, float)):
        # handle center ends at wrapper right - half handle width
        end_x = wrapper["right"] - s["w"] * 0.50
        basis = "wrapper"
    elif track and isinstance(track.get("right"), (int, float)):
        end_x = min(track["right"] + 8.0, width - 3)
        basis = "track"
    else:
        end_x = start_x
        basis = "slider"
    end_x = max(start_x + 30.0, min(end_x, width - 3))
    return {"start_x": start_x, "start_y": start_y, "end_x": end_x, "basis": basis}


def drag_slider(page, geom, rng=None):
    """Drag the official Aliyun slide-to-right-edge handle like a hand would."""
    rng = rng or random
    viewport = page.viewport_size or {"width": 1366, "height": 900}
    plan = _slider_drag_plan(geom, viewport, rng)
    if plan is None:
        return {"start_x": 0.0, "end_x": 0.0, "distance": 0.0, "steps": 0,
                "skipped": True}
    start_x, start_y, end_x = plan["start_x"], plan["start_y"], plan["end_x"]
    # approach from a nearby random offset, then settle on the handle
    page.mouse.move(start_x - rng.uniform(18, 45), start_y + rng.uniform(-5, 5), steps=8)
    time.sleep(rng.uniform(0.12, 0.24))
    page.mouse.move(start_x, start_y, steps=4)
    time.sleep(rng.uniform(0.07, 0.14))
    page.mouse.down()
    time.sleep(rng.uniform(0.06, 0.12))
    steps = rng.randint(56, 68)
    dur = rng.uniform(0.85, 1.20)
    for i in range(1, steps + 1):
        u = i / steps
        e = 0.5 - 0.5 * math.cos(math.pi * u)  # ease-in-out
        x = start_x + (end_x - start_x) * e + rng.uniform(-0.8, 0.8)
        y = start_y + math.sin(u * math.pi * 3) * rng.uniform(0.6, 1.2) + rng.uniform(-0.5, 0.5)
        page.mouse.move(x, y)
        time.sleep(dur / steps * rng.uniform(0.55, 1.55))
    for _ in range(rng.randint(2, 4)):
        page.mouse.move(end_x + rng.uniform(-0.3, 0.3), start_y + rng.uniform(-0.3, 0.3))
        time.sleep(rng.uniform(0.02, 0.05))
    time.sleep(rng.uniform(0.15, 0.28))
    page.mouse.up()
    return {"start_x": round(start_x, 1), "end_x": round(end_x, 1),
            "distance": round(end_x - start_x, 1), "steps": steps}


def find_claim_entry(page, nickname=""):
    """Return a visible locator for the official '领取积分' entry, or None."""
    try:
        loc = page.get_by_text("领取积分", exact=True)
        for i in range(loc.count()):
            el = loc.nth(i)
            if el.is_visible():
                return el
    except Exception:
        pass
    # niyou #182: on /work/home the claim card lives in the account menu.
    for trigger in ([nickname] if nickname else []) + ["积分"]:
        if not trigger:
            continue
        try:
            t = page.get_by_text(trigger, exact=True).first
            if t.count() and t.is_visible():
                t.click(timeout=5000)
                page.wait_for_timeout(700)
                loc = page.get_by_role("button", name="领取积分", exact=True)
                if loc.count():
                    for i in range(loc.count()):
                        el = loc.nth(i)
                        if el.is_visible():
                            return el
                loc2 = page.get_by_text("领取积分", exact=True)
                for i in range(loc2.count()):
                    el = loc2.nth(i)
                    if el.is_visible():
                        return el
        except Exception:
            continue
    return None


def dismiss_notices(page):
    for text in ("我知道了",):
        try:
            loc = page.get_by_text(text, exact=True)
            if loc.count() and loc.first.is_visible():
                loc.first.click(timeout=1500)
                page.wait_for_timeout(300)
        except Exception:
            pass


class ClaimRun:
    def __init__(self, args, token, uid):
        self.args = args
        self.token = token
        self.uid = uid
        self.origin = args.origin.rstrip("/")
        self.today = beijing_today()
        self.responses = []

    def on_response(self, response):
        if "daily-claim" not in response.url:
            return
        try:
            payload = response.json()
        except Exception:
            payload = {}
        rec = _parse_claim_response(response.url, response.status, payload)
        self.responses.append(rec)
        log("response: %s" % json.dumps(rec, ensure_ascii=False))

    def claim_responses(self):
        return [r for r in self.responses if r["kind"] == "claim"]

    def terminal_claim(self):
        return _terminal_claim(self.responses)

    def run(self):
        from playwright.sync_api import sync_playwright

        started = time.time()
        args = self.args
        result = {
            "uid": self.uid, "today": self.today, "mode": "official-ui",
            "profile": args.profile, "drags": 0, "refreshes": 0,
            "claim_responses": [], "outcome": "failed", "ok": False,
        }
        pw = sync_playwright().start()
        browser = None
        try:
            launch_kwargs = {
                "headless": not args.headed,
                "timeout": 90000,
                "args": [
                    "--no-sandbox", "--disable-dev-shm-usage",
                    "--disable-blink-features=AutomationControlled",
                    "--lang=zh-CN",
                ],
            }
            if args.proxy:
                launch_kwargs["proxy"] = {"server": args.proxy}
            if args.browser_channel:
                launch_kwargs["channel"] = args.browser_channel
            try:
                browser = pw.chromium.launch(**launch_kwargs)
            except Exception as exc:
                if args.browser_channel:
                    log("channel %s launch failed (%s), falling back to bundled chromium"
                        % (args.browser_channel, str(exc)[:120]))
                    launch_kwargs.pop("channel", None)
                    browser = pw.chromium.launch(**launch_kwargs)
                else:
                    raise
            try:
                probe = browser.new_page()
                raw_ua = probe.evaluate("navigator.userAgent")
                probe.close()
                ua = raw_ua.replace("HeadlessChrome/", "Chrome/")
                result["ua"] = ua
                viewport = args.viewport
                ctx = browser.new_context(
                    locale="zh-CN", timezone_id="Asia/Shanghai",
                    viewport=viewport, user_agent=ua,
                )
                ctx.add_init_script(
                    "Object.defineProperty(navigator,'webdriver',{get:()=>undefined});")
                ctx.add_cookies(build_context_cookies(self.token, args.org))
                page = ctx.new_page()
                page.on("response", self.on_response)
                api = PageApi(page, self.token)

                page.goto(self.origin + args.home_path, wait_until="domcontentloaded",
                          timeout=int(args.goto_timeout * 1000))
                page.wait_for_timeout(2500)
                consent_present = False
                try:
                    consent_present = page.locator("#agreement-consent").count() > 0
                except Exception:
                    consent_present = False
                if needs_terms_page(page.url, consent_present):
                    # 未同意《RaccoonWork 附加服务条款》会跳 /agreement：#agreement-consent
                    # 只能由用户本人在官网同意一次，脚本不自动勾选/提交。
                    result.update(outcome="needs_terms", ok=False,
                                  message="账号需先在官网人工同意 RaccoonWork 附加服务条款（/agreement）")
                    result["page_url"] = page.url
                    return result
                if "/login" in page.url:
                    result.update(outcome="auth_required", message="redirected to login page")
                    return result

                info = api.setting_info()
                result["before"] = info
                bills_before = api.bills_today(self.today)
                result["bills_before"] = bills_before
                if bills_before.get("grant_points_today", 0) > 0:
                    result.update(outcome="done", ok=True, credit=bills_before["grant_points_today"],
                                  message="今日 daily_grant 已在账单中")
                    return result
                if not info.get("enabled"):
                    result.update(outcome="inactive", message="daily_point_claim 未启用")
                    return result
                if info.get("status") == "claimed":
                    result.update(outcome="done", ok=True, message="setting_info 显示今日已领取")
                    return result
                if info.get("status") != "claimable":
                    result.update(outcome="inactive", message="setting_info 状态为 %s" % info.get("status"))
                    return result
                if args.status_only or args.inspect:
                    try:
                        doc = api.call("GET", "/api/web/auth/v1/user_info")
                        u = (doc.get("json") or {}).get("data") or {}
                        if isinstance(u, dict):
                            result["nickname"] = str(u.get("name") or u.get("nickname") or "")
                    except Exception:
                        pass
                    if args.inspect:
                        result["inspect"] = inspect_page(page, self.origin)
                        result["home_text"] = (result["inspect"].get("bodyText") or "")[:800]
                    result.update(outcome="claimable", message="今日可领取（未触发领取）")
                    return result

                dismiss_notices(page)
                page.wait_for_timeout(400)
                nickname = args.nickname or ""
                if not nickname:
                    try:
                        u = (api.call("GET", "/api/web/auth/v1/user_info").get("json") or {}).get("data") or {}
                        if isinstance(u, dict):
                            nickname = str(u.get("name") or u.get("nickname") or "")
                    except Exception:
                        pass
                entry = find_claim_entry(page, nickname)
                if entry is None:
                    result.update(outcome="no_claim_entry", message="official page has no 领取积分 entry")
                    result["page_url"] = page.url
                    if args.debug_dir:
                        self._save_debug(page, args.debug_dir, "no-entry", result)
                    return result
                self.responses.clear()
                log("clicking 领取积分")
                entry.click(timeout=5000, force=True)

                deadline = time.time() + args.timeout
                last_drag_at = 0.0
                while time.time() < deadline:
                    page.wait_for_timeout(300)
                    if self.terminal_claim():
                        break
                    claims = self.claim_responses()
                    if claims and claims[-1].get("code") not in (None, 1000201):
                        # e.g. 1000202/1000203/1000206/1000207/1000208: stop and report
                        if claims[-1].get("code") not in (0, 1000204, 1000205):
                            break
                    geom = slider_state(page)
                    if (geom.get("visible") and time.time() - last_drag_at > 2.2
                            and result["drags"] < args.max_drags):
                        page.wait_for_timeout(random.randint(550, 850))
                        geom = slider_state(page)
                        if not geom.get("visible"):
                            continue
                        warm_up_mouse(page, random.randint(2, 4))
                        drag = drag_slider(page, geom)
                        result["drags"] += 1
                        last_drag_at = time.time()
                        log("drag #%d %s" % (result["drags"], json.dumps(drag)))
                        # bounded wait after the drag
                        for _ in range(18):
                            page.wait_for_timeout(500)
                            if self.terminal_claim():
                                break
                            if popup_text(page).find("验证失败") >= 0:
                                break
                            if slider_state(page).get("visible") and time.time() - last_drag_at > 1.8:
                                break
                        if self.terminal_claim():
                            break
                        if "验证失败" in popup_text(page) and result["refreshes"] < args.max_refreshes:
                            try:
                                page.click("#aliyunCaptcha-sliding-refresh", timeout=2000)
                                result["refreshes"] += 1
                                log("clicked slider refresh #%d" % result["refreshes"])
                                page.wait_for_timeout(random.randint(700, 1100))
                            except Exception as exc:
                                log("refresh click failed: %s" % str(exc)[:100])
                        continue
                    if not geom.get("visible") and claims and claims[-1].get("code") == 1000201:
                        # SDK may be re-initialising for a second challenge; keep waiting
                        continue
                # end polling loop
                page.wait_for_timeout(800)
                result["claim_responses"] = self.claim_responses()
                last = self.claim_responses()[-1] if self.claim_responses() else None
                result["last_claim"] = last

                after = api.setting_info()
                after_bills = 0
                rows = []
                # Income bills can lag several seconds behind a successful claim
                # (observed ~7-12s on 2026-12-22 while setting_info already said
                # claimed). Keep polling briefly so reconciliation is bill-based.
                for _ in range(15):
                    b = api.bills_today(self.today)
                    after_bills = b.get("grant_points_today", 0) or 0
                    rows = b.get("grant_rows", [])
                    if after_bills > 0:
                        break
                    if not last or last.get("code") not in (0, 1000204, 1000205):
                        break
                    time.sleep(1.5)
                result["after"] = after
                result["bills_after"] = {"grant_points_today": after_bills, "grant_rows": rows}
                result.update(_decide_claim_outcome(
                    self.claim_responses(), after,
                    {"grant_points_today": after_bills, "grant_rows": rows},
                    fallback_points=info.get("points"), today=self.today))
                result["elapsed_ms"] = int((time.time() - started) * 1000)
                if not result.get("ok") and args.debug_dir:
                    self._save_debug(page, args.debug_dir, result.get("outcome"), result)
                return result
            finally:
                if not args.fast_exit:
                    try:
                        browser.close()
                    except Exception:
                        pass
        finally:
            # In --fast-exit mode (sidecar), skip graceful browser/driver shutdown:
            # on tiny VPS hosts browser.close() can stall for minutes in swap.
            # The caller kills the whole process group after reading the result.
            if not args.fast_exit:
                try:
                    pw.stop()
                except Exception:
                    pass

    @staticmethod
    def _save_debug(page, debug_dir, tag, result):
        try:
            os.makedirs(debug_dir, exist_ok=True)
            stamp = time.strftime("%Y%m%d-%H%M%S")
            png = os.path.join(debug_dir, "claim-%s-%s.png" % (tag, stamp))
            page.screenshot(path=png, full_page=False)
            try:
                # 截图里有账号昵称 / 积分等 PII：不能留成 0644
                os.chmod(png, 0o600)
            except OSError:
                pass
            log("saved failure screenshot: %s" % png)
        except Exception:
            pass


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--account-file", help="account JSON file (access_token/token field)")
    parser.add_argument("--token-file", help="file containing the raw access token only")
    parser.add_argument("--stdin-json", action="store_true", help="read {token} JSON from stdin")
    parser.add_argument("--origin", default=DEFAULT_ORIGIN)
    parser.add_argument("--home-path", default=HOME_PATH)
    parser.add_argument("--org", default="")
    parser.add_argument("--profile", default="chrome-desktop")
    parser.add_argument("--profiles", default="", help="reserved for multi-profile runs; prototype uses first")
    parser.add_argument("--headed", action="store_true")
    parser.add_argument("--browser-channel", default="chromium",
                        help="Playwright chromium channel (default: chromium = full binary/new headless); empty = bundled")
    parser.add_argument("--proxy", default="", help="e.g. socks5://127.0.0.1:18080")
    parser.add_argument("--status-only", action="store_true", help="check claim state without clicking")
    parser.add_argument("--inspect", action="store_true", help="dump visible claim entries and exit")
    parser.add_argument("--timeout", type=float, default=40.0)
    parser.add_argument("--goto-timeout", type=float, default=60.0,
                        help="seconds allowed for the official page domcontentloaded")
    parser.add_argument("--fast-exit", action="store_true",
                        help="write result then os._exit without browser.close() (caller kills process group)")
    parser.add_argument("--max-drags", type=int, default=3)
    parser.add_argument("--max-refreshes", type=int, default=2)
    parser.add_argument("--debug-dir", default="")
    parser.add_argument("--nickname", default="")
    parser.add_argument("--result-file", default="")
    parser.add_argument("--viewport", type=int, nargs=2, default=[1366, 900],
                        metavar=("WIDTH", "HEIGHT"))
    args = parser.parse_args(argv)
    args.viewport = {"width": args.viewport[0], "height": args.viewport[1]}

    token, org, uid = load_credentials(args)
    if not token:
        print(json.dumps({"ok": False, "outcome": "error", "message": "no token provided"}))
        return 2
    if not args.org:
        args.org = org or ""
    run = ClaimRun(args, token, uid)
    try:
        result = run.run()
    except Exception as exc:  # noqa: BLE001
        result = {"ok": False, "outcome": "error", "uid": uid,
                  "message": "%s: %s" % (type(exc).__name__, str(exc)[:300])}
    line = json.dumps(result, ensure_ascii=False)
    if args.result_file:
        try:
            with open(args.result_file, "w", encoding="utf-8") as fh:
                json.dump(result, fh, ensure_ascii=False, indent=2)
        except OSError:
            pass
    print(line)
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:
        pass
    if args.fast_exit:
        # Skip Playwright/Python teardown; the sidecar kills our process group.
        # 退出码必须反映结果：否则 sidecar 记到的 subprocess_rc 永远是 0。
        os._exit(0 if result.get("ok") else 3)
    return 0 if result.get("ok") or result.get("outcome") in ("claimable",) else 1


if __name__ == "__main__":
    sys.exit(main())

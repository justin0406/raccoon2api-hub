# -*- coding: utf-8 -*-
"""后台定时任务：保活续期、积分刷新、签到兜底。

三条硬约束（来自线上实测）：

1. 保活间隔必须 <= 续期窗口（`refresh_skew_seconds`，默认 6h），否则会漏掉临期号；
2. 任务只在「已启用且有账号」时才发网络请求，全部异常吞掉并记日志，绝不让网关崩；
3. 每个任务单线程串行执行，避免与请求线程抢同一把账号锁造成刷新风暴。
"""

import os
import threading
import time

import raccoon_client as rc

DEFAULT_KEEPALIVE_INTERVAL = 1800.0      # 30 分钟（远小于 6h 续期窗口）
DEFAULT_CREDITS_INTERVAL = 3600.0        # 1 小时
DEFAULT_CHECKIN_INTERVAL = 6 * 3600.0    # 6 小时（兜底；请求路径也会触发自动签到）
MIN_INTERVAL = 60.0
# 单个任务体里每次上游调用的超时（秒）：显式传给 rc.keepalive / rc.refresh_credits，
# 不让「任务体卡住」变成「永久漏跑」。
TASK_HTTP_TIMEOUT = 30.0


def _env_float(name, default):
    raw = os.environ.get(name, "").strip()
    if not raw:
        return float(default)
    try:
        return max(MIN_INTERVAL, float(raw))
    except (TypeError, ValueError):
        return float(default)


class Scheduler(object):
    def __init__(self, data_dir, log=None):
        self.data_dir = data_dir
        self._log = log or (lambda message: None)
        self._stop = threading.Event()
        self._threads = []
        self._workers = {}
        self._lock = threading.Lock()
        self._runtime = {}

    def status(self):
        """面板用只读运行态：每任务间隔/上次起止/结果/下次预计。"""
        with self._lock:
            tasks = {name: dict(info) for name, info in self._runtime.items()}
        return {"enabled": True, "tasks": tasks}

    # ---- 任务体 -----------------------------------------------------------

    def _config(self):
        cfg = rc.load_config(self.data_dir)
        if not rc.configured_config(cfg):
            return None
        return cfg

    def _keepalive(self):
        cfg = self._config()
        if cfg is None:
            return
        res = rc.keepalive(cfg, timeout=self._task_timeout())
        if not res.get("ok", True):
            self._log("小浣熊自动保活异常：%s" % (res.get("message") or "未知错误"))
        elif res.get("refreshed") or res.get("errors"):
            self._log("保活：续期 %s 个，错误 %s" % (res.get("refreshed"),
                                                 len(res.get("errors") or [])))

    def _credits(self):
        cfg = self._config()
        if cfg is None:
            return
        res = rc.refresh_credits(cfg, timeout=self._task_timeout())
        if res.get("errors"):
            self._log("积分刷新：%d 个账号失败" % len(res.get("errors") or []))

    def _checkin(self):
        cfg = self._config()
        if cfg is None:
            return
        if not cfg.get("credits_auto_claim", True):
            # 关掉自动签到/代领时只保留人工触发（面板「签到」）
            return
        res = rc.checkin(cfg)
        self._log("签到兜底：%s" % str(res.get("message") or res.get("ok"))[:160])

    # ---- 线程 -------------------------------------------------------------

    def _task_timeout(self):
        raw = os.environ.get("RACCOON_TASK_TIMEOUT_SECONDS", "").strip()
        if not raw:
            return TASK_HTTP_TIMEOUT
        try:
            return max(1.0, float(raw))
        except (TypeError, ValueError):
            return TASK_HTTP_TIMEOUT

    def _run_once(self, name, fn):
        ok = True
        err = ""
        started = time.time()
        try:
            fn()
        except rc.RaccoonError as exc:
            ok = False
            err = "失败：%s" % str(exc)[:200]
            self._log("定时任务 %s 失败：%s" % (name, str(exc)[:200]))
        except Exception as exc:  # noqa: BLE001 - 定时任务绝不能把网关带崩
            ok = False
            err = "异常：%r" % exc
            self._log("定时任务 %s 异常：%r" % (name, exc))
        finally:
            with self._lock:
                rt = self._runtime.get(name)
                if rt is not None:
                    rt["running"] = False
                    rt["last_ok"] = ok
                    rt["last_error"] = err
                    rt["last_duration"] = round(time.time() - started, 3)
                    rt["last_done"] = time.time()

    def _loop(self, name, interval, fn):
        # 启动后先等一个随机相位，避免三个任务同时打上游
        first = min(interval, 5.0 + (hash(name) % 10))
        with self._lock:
            rt = self._runtime.get(name)
            if rt is not None:
                rt["next_run"] = time.time() + first
        if self._stop.wait(first):
            return
        worker = None
        while not self._stop.is_set():
            started = time.time()
            if worker is not None and worker.is_alive():
                # 上一轮还卡着：本轮跳过，绝不再起一个（任务堆叠会打爆上游）
                self._log("定时任务 %s 上一轮仍在运行，本轮跳过" % name)
            else:
                with self._lock:
                    rt = self._runtime.get(name)
                    if rt is not None:
                        rt["running"] = True
                        rt["last_run"] = started
                worker = threading.Thread(target=self._run_once, args=(name, fn),
                                          name="raccoon-%s-worker" % name, daemon=True)
                self._workers[name] = worker
                worker.start()
                worker.join(timeout=interval)
                if worker.is_alive():
                    self._log("定时任务 %s 超过 %.0fs 未结束，本轮放弃（上一轮仍在跑）"
                              % (name, interval))
            elapsed = time.time() - started
            wait = max(MIN_INTERVAL, interval - elapsed)
            with self._lock:
                rt = self._runtime.get(name)
                if rt is not None:
                    rt["next_run"] = time.time() + wait
            if self._stop.wait(wait):
                return

    def start(self):
        tasks = [
            ("keepalive", _env_float("RACCOON_KEEPALIVE_INTERVAL",
                                     DEFAULT_KEEPALIVE_INTERVAL), self._keepalive),
            ("credits", _env_float("RACCOON_CREDITS_INTERVAL",
                                   DEFAULT_CREDITS_INTERVAL), self._credits),
            ("checkin", _env_float("RACCOON_CHECKIN_INTERVAL",
                                   DEFAULT_CHECKIN_INTERVAL), self._checkin),
        ]
        with self._lock:
            self._runtime = {
                name: {"interval": float(interval), "running": False,
                       "last_run": 0.0, "last_done": 0.0, "last_ok": None,
                       "last_error": "", "last_duration": 0.0, "next_run": 0.0}
                for name, interval, _fn in tasks
            }
        for name, interval, fn in tasks:
            thread = threading.Thread(target=self._loop, args=(name, interval, fn),
                                      name="raccoon-%s" % name, daemon=True)
            thread.start()
            self._threads.append(thread)
        self._log("定时任务已启动：%s" % ", ".join(
            "%s=%ds" % (name, int(interval)) for name, interval, _fn in tasks))
        return self

    def stop(self, join_timeout=2.0):
        """停止调度并等待线程退出；join_timeout 可注入（测试用，默认 2s）。"""
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=join_timeout)
        stuck = [name for name, worker in self._workers.items() if worker.is_alive()]
        for worker in self._workers.values():
            worker.join(timeout=join_timeout)
        if stuck:
            self._log("定时任务未退出（已放弃）：%s" % ", ".join(sorted(stuck)))
        self._workers = {}
        self._threads = []


def start(data_dir, log=None):
    return Scheduler(data_dir, log=log).start()

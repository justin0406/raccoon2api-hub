# -*- coding: utf-8 -*-
"""思考复读守卫。

上游个别模型在长时间思考后会无限复读同一行或同一小段，客户端永远等不到正文。
这里只保留两条最不易误杀的判据，立场是「宁可漏报，不可误杀」：

1. 同一行连续重复 >= ``line_repeat`` 次，且行长 >= ``min_line_len``；
2. 行内周期重复：周期 p ∈ [2, ``period_max``]，同一单元连续 >= ``period_repeat`` 次，
   累计 >= ``period_chars`` 字符，且单元里必须含字母或汉字（纯空白/纯标点不算）。

用法::

    guard = LoopGuard()
    for delta in deltas:
        if guard.feed(delta):
            ...  # 判定复读，终止本次回复
"""

import re

_UNIT_OK = re.compile(r"[0-9A-Za-z\u4e00-\u9fff]")
_DIGIT_RE = re.compile(r"\d")
_SPACE_RE = re.compile(r"\s+")

# 没有换行的超长行：_buf 只保留尾部这么多字符，避免逐字符 append 无上限增长
_BUF_KEEP = 4096
# 短流（已喂 < 这么多字符）按半个 check_every 检查：避免复读刚好在两次检查之间
# 结束的短输出被漏掉（长流仍按完整 check_every 步进，省 CPU）。
_EARLY_CHECK_CHARS = 512


def _normalize(text):
    """数字统一成 `#`、空白折叠成单空格：带序号/变量的复读也能被认出来。"""
    if _DIGIT_RE.search(text):
        text = _DIGIT_RE.sub("#", text)
    return _SPACE_RE.sub(" ", text).strip()


def _substantive(text, min_len):
    """去掉数字与空白后仍有 >= min_len 个字符。

    纯数字表格 / 计数器（`2024-01-01 100` / `2024-01-02 101` …）归一化后会变得
    完全相同，但那是正常输出，必须放过——宁可漏放，不可误杀。
    """
    stripped = _SPACE_RE.sub("", text)
    if _DIGIT_RE.search(stripped):
        stripped = _DIGIT_RE.sub("", stripped)
    return len(stripped) >= min_len


class LoopGuard(object):
    def __init__(self, line_repeat=8, min_line_len=12, period_max=40,
                 period_repeat=16, period_chars=160, window=1024, check_every=256):
        self.line_repeat = max(2, int(line_repeat))
        self.min_line_len = max(1, int(min_line_len))
        self.period_max = max(2, int(period_max))
        self.period_repeat = max(2, int(period_repeat))
        self.period_chars = max(1, int(period_chars))
        self.window = max(256, int(window))
        self.check_every = max(1, int(check_every))
        self._buf = []
        self._prev_line = None
        self._prev_norm = None
        self._line_run = 0
        self._recent = ""
        self._recent_norm = ""
        self._pending = []
        self._since_check = 0
        self._fed = 0
        self.tripped = ""

    def feed(self, text):
        """喂入一段增量文本；返回 True 表示判定为复读。"""
        if not text:
            return False
        for ch in text:
            if ch == "\n":
                if self._finish_line():
                    self.tripped = "line"
                    return True
            elif ch == "\r":
                continue
            else:
                self._buf.append(ch)
                if len(self._buf) > _BUF_KEEP:
                    del self._buf[:-_BUF_KEEP]
        self._pending.append(text)
        self._fed += len(text)
        self._since_check += len(text)
        step = self.check_every
        if self._fed < _EARLY_CHECK_CHARS:
            step = max(32, step // 2)
        if self._since_check < step:
            return False
        # 保留超出的余数（等价于每 step 字符检查一次），大块一次喂入时直接清零
        self._since_check = (self._since_check - step
                             if self._since_check < 2 * step else 0)
        self._rebuild_recent()
        if self._check_period():
            self.tripped = "period"
            return True
        if self._check_period(self._recent_norm, normalized=True):
            self.tripped = "period"
            return True
        return False

    def _rebuild_recent(self):
        """按 check_every 批量重建尾部窗口：不在每一帧上拷一遍 8KB。"""
        text = "".join(self._pending)
        self._pending = []
        if not text:
            return
        if len(text) >= self.window:
            self._recent = text[-self.window:]
        else:
            self._recent = (self._recent + text)[-self.window:]
        self._recent_norm = _normalize(self._recent)

    def _finish_line(self):
        line = "".join(self._buf).strip()
        self._buf = []
        if len(line) < self.min_line_len:
            self._prev_line = None
            self._prev_norm = None
            self._line_run = 0
            return False
        norm = _normalize(line) if _substantive(line, self.min_line_len) else None
        if line == self._prev_line:
            self._line_run += 1
        elif norm is not None and norm == self._prev_norm:
            # 只差序号/变量的重复行（"第1步 …" / "第2步 …"）也算复读
            self._line_run += 1
        else:
            self._line_run = 1
        self._prev_line = line
        self._prev_norm = norm
        return self._line_run >= self.line_repeat

    def _check_period(self, tail=None, normalized=False):
        tail = self._recent if tail is None else tail
        n = len(tail)
        if n < self.period_chars:
            return False
        max_period = min(self.period_max, n // self.period_repeat)
        for period in range(2, max_period + 1):
            unit = tail[n - period:]
            if not _UNIT_OK.search(unit):
                continue
            if normalized and not _substantive(unit, self.min_line_len):
                # 归一化后只剩数字/空白的单元（计数器、表格行）不算复读
                continue
            reps = 1
            while n - (reps + 1) * period >= 0 and \
                    tail[n - (reps + 1) * period:n - reps * period] == unit:
                reps += 1
            if reps >= self.period_repeat and reps * period >= self.period_chars:
                return True
        return False

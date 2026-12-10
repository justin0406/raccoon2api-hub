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


class LoopGuard(object):
    def __init__(self, line_repeat=8, min_line_len=12, period_max=40,
                 period_repeat=16, period_chars=160, window=8192, check_every=64):
        self.line_repeat = max(2, int(line_repeat))
        self.min_line_len = max(1, int(min_line_len))
        self.period_max = max(2, int(period_max))
        self.period_repeat = max(2, int(period_repeat))
        self.period_chars = max(1, int(period_chars))
        self.window = max(256, int(window))
        self.check_every = max(1, int(check_every))
        self._buf = []
        self._prev_line = None
        self._line_run = 0
        self._recent = ""
        self._since_check = 0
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
        self._recent = (self._recent + text)[-self.window:]
        self._since_check += len(text)
        if self._since_check < self.check_every:
            return False
        self._since_check = 0
        if self._check_period():
            self.tripped = "period"
            return True
        return False

    def _finish_line(self):
        line = "".join(self._buf).strip()
        self._buf = []
        if len(line) < self.min_line_len:
            self._prev_line = None
            self._line_run = 0
            return False
        if line == self._prev_line:
            self._line_run += 1
        else:
            self._prev_line = line
            self._line_run = 1
        return self._line_run >= self.line_repeat

    def _check_period(self):
        tail = self._recent
        n = len(tail)
        if n < self.period_chars:
            return False
        max_period = min(self.period_max, n // self.period_repeat)
        for period in range(2, max_period + 1):
            unit = tail[n - period:]
            if not _UNIT_OK.search(unit):
                continue
            reps = 1
            while n - (reps + 1) * period >= 0 and \
                    tail[n - (reps + 1) * period:n - reps * period] == unit:
                reps += 1
            if reps >= self.period_repeat and reps * period >= self.period_chars:
                return True
        return False

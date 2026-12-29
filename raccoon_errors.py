# -*- coding: utf-8 -*-
"""异常类型（零依赖，不 import 其它 raccoon 模块）。

从 ``raccoon_client.py`` 的原有「异常」分节机械搬移而来；行为与拆分前逐字等价。
"""


# ---------------------------------------------------------------------------
# 异常
# ---------------------------------------------------------------------------

class RaccoonError(Exception):
    def __init__(self, message, status=None, code=None):
        super(RaccoonError, self).__init__(message)
        self.status = status
        self.code = code


class RaccoonUnavailable(RaccoonError):
    pass


class UpstreamNotSent(RaccoonUnavailable):
    """连接建立/握手阶段就失败，请求字节一个都还没发出（可安全重试）。"""


class RaccoonBusy(RaccoonUnavailable):
    """池里还有健康账号，只是并发名额暂时被占满。"""


class RaccoonAuthError(RaccoonError):
    pass


class RaccoonBadRequest(RaccoonError):
    pass


class RaccoonSlotFullError(RaccoonBadRequest):
    """代理槽已满：绑定或启用账号会超过槽位 max_accounts 上限。"""


class RaccoonContextLimit(RaccoonBadRequest):
    """输入超过模型上下文上限：请求本身的问题，不换号、不冷却、不重试。

    对外固定文案 + code=context_length_exceeded，不回显上游阈值与请求 id
    （rsfree b2bd67bb）。继承 BadRequest 以复用既有的「release + raise」路径。
    """


CONTEXT_LIMIT_MESSAGE = "请求输入超过模型的上下文上限，请缩短输入或减少对话历史后重试"


class RaccoonNotFound(RaccoonError):
    pass


class RaccoonConflict(RaccoonError):
    pass


class RaccoonUpstreamError(RaccoonError):
    """上游 HTTP 200 但 SSE 内嵌错误，或限流/欠费类业务拒绝。"""


class RaccoonRestricted(RaccoonError):
    """账号级限制（200108/200109 风控、200114 无权访问模型服务）：换模型无效，窗口内重试只会加深标记。"""


class RaccoonRejected(RaccoonError):
    """内容 / 策略拒答：请求本身被否，账号完全无辜。

    不惩罚账号（不计 auth_err_count、不冷却）、不重放 prompt、不换号重试；
    用量行只记固定诊断文案 + 上游 code，避免把被拒内容写进流水。
    """
    retryable = False


class RaccoonServerError(RaccoonError):
    """上游 5xx 或网关超时。"""
    def __init__(self, message, status=502, account_uid=None, retryable=True, code=None):
        super(RaccoonServerError, self).__init__(message, status=status, code=code)
        self.account_uid = account_uid
        self.retryable = bool(retryable)


class RaccoonTimeout(RaccoonServerError):
    """上游正文超时：流式首帧后相邻数据空闲、非流式读完正文的总预算。"""
    def __init__(self, message, status=504, account_uid=None):
        super(RaccoonTimeout, self).__init__(message, status=status,
                                             account_uid=account_uid)


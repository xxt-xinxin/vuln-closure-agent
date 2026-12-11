"""数据源错误分类。

区分两类错误，避免把“没权限”误判成“服务挂了”，也避免把任何失败误判成“没有漏洞”：
  - SourceUnreachableError：网络不通、超时、连接被拒绝、5xx 等
  - SourceUnauthorizedError：401/403、凭据缺失或无效、capset 未授权等
"""
from __future__ import annotations


class SourceError(Exception):
    kind = "source_error"

    def __init__(self, message: str, *, detail: dict | None = None):
        super().__init__(message)
        self.detail = detail or {}


class SourceUnreachableError(SourceError):
    kind = "unreachable"


class SourceUnauthorizedError(SourceError):
    kind = "unauthorized"


class SourceProtocolError(SourceError):
    """响应可达但格式不符合约定（例如返回的不是记录列表）。"""

    kind = "protocol_error"

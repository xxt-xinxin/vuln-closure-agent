"""DataSource 接口定义。"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class FetchResult:
    """一次取数的结果与取数证据。

    evidence 只记录本次取数**实际发生**的事实（来源类型、路径/端点、HTTP 状态码、记录数等），
    不写入任何推测内容；凭据不会写入 evidence。
    """

    records: list[dict[str, Any]]
    source_kind: str
    evidence: dict[str, Any] = field(default_factory=dict)


class DataSource(ABC):
    """所有数据源的统一接口。

    约定：
      - 成功：返回 FetchResult（records 可以为空列表，表示“确实没有记录”）
      - 不可达：抛 SourceUnreachableError
      - 无权限：抛 SourceUnauthorizedError
      - 协议异常：抛 SourceProtocolError
    失败时绝不返回空列表，以免下游把失败当成“无漏洞”。
    """

    kind: str = "abstract"

    @abstractmethod
    def fetch(self) -> FetchResult:  # pragma: no cover - 接口
        raise NotImplementedError

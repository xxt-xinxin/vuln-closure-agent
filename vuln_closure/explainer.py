"""模型解释接口（M-01）—— 默认关闭，可插拔，不实际调用任何模型。

设计约束：
  - 模型只能基于代码已经得出的结构化结论生成文字解释，不能修改状态、逾期天数、升级级别或证据。
  - 默认实现 NullExplainer 不调用任何外部服务，也不需要任何 Key。
  - 如需接入模型，实现 Explainer 接口并显式启用；本仓库不包含任何模型调用实现。
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from .rules import Rules


class Explainer(ABC):
    name = "abstract"

    @abstractmethod
    def explain(self, report: dict[str, Any]) -> str | None:  # pragma: no cover - 接口
        raise NotImplementedError


class NullExplainer(Explainer):
    """关闭状态：不生成解释。"""

    name = "disabled"

    def explain(self, report: dict[str, Any]) -> str | None:
        return None


def build_explainer(rules: Rules, requested: bool = False) -> Explainer:
    """只有规则文件 llm.enabled=true 且命令行显式请求时才可能启用；
    当前没有任何可用的模型实现，因此始终返回 NullExplainer。"""
    enabled_in_rules = bool(rules.data.get("llm", {}).get("enabled", False))
    if requested and enabled_in_rules:
        # TODO(可选)：在此接入模型解释实现。接入后仍须保证只读：不得改写 report 中的判定结果。
        return NullExplainer()
    return NullExplainer()

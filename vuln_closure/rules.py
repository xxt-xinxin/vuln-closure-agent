"""规则加载、校验与查询。

所有业务阈值都从 knowledge/rules.yaml 读取；业务代码不在源码里硬编码阈值。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import mini_yaml

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "knowledge" / "rules.yaml"

_REQUIRED_SECTIONS = [
    "meta", "fields", "missing_policy", "status_aliases",
    "canonical_statuses", "active_statuses", "terminal_statuses", "transitions",
    "dedup", "sla", "age_basis_rules", "reopen", "pause", "retest", "stall",
    "escalation", "source_failure", "llm",
]


class RulesError(ValueError):
    pass


@dataclass
class Rules:
    data: dict[str, Any]
    path: Path
    sha256: str

    # ---- 通用 ----
    def section(self, name: str) -> Any:
        return self.data[name]

    def rule_id(self, section: str) -> str:
        sec = self.data.get(section)
        if isinstance(sec, dict) and "id" in sec:
            return str(sec["id"])
        return section

    # ---- 字段 ----
    @property
    def critical_fields(self) -> list[str]:
        return list(self.data["fields"]["critical"])

    @property
    def important_fields(self) -> list[str]:
        return list(self.data["fields"].get("important", []))

    # ---- 归一化 ----
    def normalize_status(self, raw: Any) -> str | None:
        return _alias_lookup(self.data["status_aliases"], raw)

    def allowed_transitions(self, status: str) -> list[str]:
        for t in self.data["transitions"]:
            if t["from"] == status:
                return list(t.get("to", []))
        return []

    # ---- SLA ----
    # ---- 升级 ----
    @property
    def escalation_rules(self) -> list[dict[str, Any]]:
        return list(self.data["escalation"]["rules"])

    def level_rank(self, level: str) -> int:
        order = list(self.data["escalation"]["levels"].keys())
        return order.index(level)


def _norm_token(raw: Any) -> str | None:
    if raw is None:
        return None
    s = str(raw).strip().lower()
    if s == "":
        return None
    return s.replace(" ", "_").replace("-", "_")


def _alias_lookup(table: dict[str, list[Any]], raw: Any) -> str | None:
    token = _norm_token(raw)
    if token is None:
        return None
    for canonical, aliases in table.items():
        if token == _norm_token(canonical):
            return canonical
        for a in aliases or []:
            if token == _norm_token(a):
                return canonical
    return None


def validate_rules(data: dict[str, Any]) -> None:
    if not isinstance(data, dict):
        raise RulesError("规则文件顶层必须是映射")
    missing = [s for s in _REQUIRED_SECTIONS if s not in data]
    if missing:
        raise RulesError(f"规则文件缺少章节：{missing}")
    canon = set(data["canonical_statuses"])
    for group in ("active_statuses", "terminal_statuses"):
        bad = set(data[group]) - canon
        if bad:
            raise RulesError(f"{group} 中存在未定义状态：{sorted(bad)}")
    for s, aliases in data["status_aliases"].items():
        if s not in canon:
            raise RulesError(f"status_aliases 中的 {s} 不是规范状态")
    for t in data["transitions"]:
        if t["from"] not in canon or any(x not in canon for x in t.get("to", [])):
            raise RulesError(f"transitions 引用了未定义状态：{t}")
    if data["sla"].get("basis") != "source_due_at":
        raise RulesError("sla.basis 必须为 source_due_at（截止时间以数据源 due_at 为准）")
    if data["age_basis_rules"]["use"] in data["age_basis_rules"]["never_use"]:
        raise RulesError("age_basis_rules.use 不能同时出现在 never_use 中")
    levels = set(data["escalation"]["levels"].keys())
    for r in data["escalation"]["rules"]:
        if r["level"] not in levels:
            raise RulesError(f"升级规则 {r.get('id')} 使用了未定义级别 {r['level']}")


def load_rules(path: str | Path | None = None) -> Rules:
    p = Path(path) if path else DEFAULT_RULES_PATH
    raw = p.read_bytes()
    data = mini_yaml.loads(raw.decode("utf-8"))
    validate_rules(data)
    return Rules(data=data, path=p, sha256=hashlib.sha256(raw).hexdigest())

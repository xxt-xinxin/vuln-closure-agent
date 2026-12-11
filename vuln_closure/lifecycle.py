"""生命周期、复测、逾期、停滞与升级判定（S-02、O-01~O-04、R-01~R-04、T-01、E-01/E-02）。

输出的每个结论都带 rule_refs（命中的规则 ID）和 evidence（计算依据），
保证报告中的结论可追溯到规则文件与输入数据。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .dedup import DedupGroup
from .normalize import NormalizedRecord, record_ref
from .rules import Rules
from .timeutil import fmt

DAY = timedelta(days=1)


@dataclass
class ItemResult:
    key: str
    finding_ids: list[str]
    asset: str | None
    vulnerability: str | None
    component: str | None
    location: str | None
    source_status: str | None
    closure_status: str
    assumption: str | None = None
    overdue: bool = False
    overdue_days: int = 0
    due_at: str | None = None
    stalled: bool = False
    retest_verdict: str = "无复测"
    escalation_level: str = "L0"
    escalation_rules: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    rule_refs: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    merged_from: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _add_ref(item: ItemResult, ref: str) -> None:
    if ref not in item.rule_refs:
        item.rule_refs.append(ref)


def _add_flag(item: ItemResult, flag: str) -> None:
    if flag not in item.flags:
        item.flags.append(flag)


# ---------------------------------------------------------------------------
# 复测判定（R 系列）
# ---------------------------------------------------------------------------
def judge_retests(retests: list[dict[str, Any]], rules: Rules) -> tuple[str, dict[str, Any]]:
    """返回 (复测结论, 证据)。复测结论取值：
    无复测 / 可信已修复 / 复测仍存在 / 证据不足
    """
    cfg = rules.data["retest"]
    if not retests:
        return "无复测", {}
    dated = sorted(retests, key=lambda r: r["at"] or datetime.min.replace(tzinfo=None), reverse=False)
    latest = dated[-1]
    result = (latest.get("result") or "").lower()
    method = (latest.get("method") or "").lower()
    ev = {
        "latest_retest_at": fmt(latest.get("at")),
        "latest_retest_result": latest.get("result"),
        "latest_retest_method": latest.get("method"),
        "evidence_ref": latest.get("evidence_ref"),
        "retest_count": len(retests),
    }
    proto_map = cfg.get("proto_result_map") or {}
    if result in proto_map:
        ev["proto_retest_result"] = result
        result = proto_map[result]
    trusted = method in cfg["methods_can_prove_fixed"]
    if result == "still_present":
        # 任何方式看到“仍存在”都足以说明未修复（看到即存在）
        return "复测仍存在", ev
    if result == "fixed":
        if trusted:
            return "可信已修复", ev
        ev["why_insufficient"] = (
            f"复测方式 {method or '未记录'} 的“未发现”不能证明已修复"
            if method in cfg["methods_cannot_prove_fixed"]
            else "复测方式未知，不能作为已修复依据"
        )
        return "证据不足", ev
    ev["why_insufficient"] = "复测结果为 inconclusive 或不在有效取值内"
    return "证据不足", ev


# ---------------------------------------------------------------------------
# 单项判定
# ---------------------------------------------------------------------------
def evaluate_group(group: DedupGroup, rules: Rules, now: datetime) -> ItemResult:
    rec = group.primary
    item = ItemResult(
        key=group.key_display,
        finding_ids=[record_ref(r) for r in [group.primary] + group.duplicates],
        asset=rec.asset,
        vulnerability=rec.vulnerability,
        component=rec.component,
        location=rec.location,
        assumption=rec.assumption,
        source_status=rec.status,
        closure_status="",
        merged_from=[record_ref(d) for d in group.duplicates],
    )
    for fl in group.flags:
        _add_flag(item, fl)
    if group.duplicates:
        _add_ref(item, rules.rule_id("dedup"))
        item.evidence["dedup"] = {
            "merged_count": len(group.duplicates),
            "primary": record_ref(group.primary),
            "conflicts": group.conflicts,
        }

    # K-01/K-03 关键字段缺失或无效 => 数据待补，不做后续判定
    members = [group.primary] + group.duplicates
    bad = [r for r in members if not r.is_valid]
    if bad:
        item.closure_status = rules.data["missing_policy"]["action"]
        _add_ref(item, "K-01")
        _add_ref(item, rules.rule_id("missing_policy"))
        item.evidence["data_quality"] = [
            {
                "record": record_ref(r),
                "missing_critical": r.missing_critical,
                "invalid_fields": r.invalid_fields,
            }
            for r in bad
        ]
        _add_flag(item, "DATA_INCOMPLETE")
        item.escalation_level = "L0"
        return item

    for r in members:
        if r.missing_important:
            item.evidence.setdefault("missing_important", {})[record_ref(r)] = r.missing_important

    status = rec.status
    verdict, rt_ev = judge_retests(rec.retests, rules)
    item.retest_verdict = verdict
    if rt_ev:
        item.evidence["retest"] = rt_ev
        _add_ref(item, rules.rule_id("retest"))

    regression = False
    closure: str

    active = set(rules.data["active_statuses"])
    if status in active:
        if verdict == "可信已修复":
            closure = "已闭环"
            _add_flag(item, "STATUS_LAGS_RETEST")  # 复测已通过但台账状态未更新
        elif verdict == "复测仍存在":
            closure = "复测未通过"
        else:
            closure = "跟踪中"
    elif status == "fixed_pending_retest":
        if verdict == "可信已修复":
            closure = "已闭环"
        elif verdict == "复测仍存在":
            # 项目约束：工单声称修复但复测仍发现 => 重新打开
            closure = "重新打开"
            _add_flag(item, "REOPENED_AFTER_CLAIMED_FIX")
            # S-02：fixed_pending_retest -> fixing 属于允许的回退
            if "fixing" in rules.allowed_transitions(status):
                _add_ref(item, "S-02")
        else:
            closure = "已修复待复测"
            _add_ref(item, "R-02")
            if verdict == "证据不足":
                _add_flag(item, "RETEST_EVIDENCE_INSUFFICIENT")
                _add_ref(item, "R-04")
    elif status == "closed":
        # 项目约束：仅当复测证据支持时才能关闭；已关闭后再发现 => 重新打开
        if verdict == "复测仍存在" and rules.data["retest"]["reopen_on_trusted_still_present"]:
            closure = "重新打开"
            regression = True
            _add_ref(item, "R-03")
            _add_flag(item, "REGRESSION")
        elif verdict == "证据不足":
            closure = "需人工确认"
            _add_flag(item, "CLOSED_WITHOUT_TRUSTED_RETEST")
            _add_ref(item, "R-04")
        elif verdict == "无复测":
            closure = "需人工确认"
            _add_flag(item, "CLOSED_WITHOUT_RETEST")
            _add_ref(item, "R-04")
        else:
            closure = "已闭环"
            _add_ref(item, "R-02")
    elif status == "accepted_risk":
        closure = "风险接受"
    elif status == "false_positive":
        closure = "误报关闭"
    else:  # pragma: no cover - 归一化阶段已排除
        closure = "数据待补"

    item.closure_status = closure
    if closure == "重新打开":
        # O-03：重新打开不改写截止时间，仍按数据源 due_at 判定逾期
        _add_ref(item, rules.rule_id("reopen"))

    # ---- 逾期（O-01/O-02）----
    # 截止时间以数据源自带 due_at 为准；缺失时不推算，逾期结论为“无法判定”
    due = rec.due_at
    start = rec.times.get(rules.data["age_basis_rules"]["use"])
    open_for_sla = closure in ("跟踪中", "重新打开") or (
        closure == "已修复待复测" and not rules.data["pause"]["pause_when_pending_retest"]
    )
    if due is not None:
        item.due_at = fmt(due)
        _add_ref(item, rules.rule_id("sla"))
        if open_for_sla and now > due:
            item.overdue = True
            item.overdue_days = (now - due) // DAY
        item.evidence["age_basis"] = {
            "due_basis": "source_due_at",
            "due_at": fmt(due),
            "first_seen": fmt(start),
            "ignored_fields": {
                f: fmt(rec.times.get(f)) for f in rules.data["age_basis_rules"]["never_use"]
            },
            "now": fmt(now),
        }
        _add_ref(item, rules.rule_id("age_basis_rules"))
    else:
        item.evidence["age_basis"] = {
            "due_basis": "missing",
            "overdue_verdict": rules.data["sla"].get("missing_due_at_action", "逾期无法判定"),
            "first_seen": fmt(start),
        }
        _add_flag(item, "DUE_AT_MISSING")
        _add_ref(item, rules.rule_id("sla"))

    # ---- 停滞（T-01）与复测超时（O-04）----
    retest_overdue = False
    if closure in ("跟踪中", "重新打开"):
        progress_times = [rec.times.get(f) for f in rules.data["stall"]["progress_fields"]]
        progress_times = [t for t in progress_times if t is not None]
        last_progress = max(progress_times) if progress_times else start
        if last_progress is not None:
            idle_days = (now - last_progress) // DAY
            if idle_days > int(rules.data["stall"]["stall_days"]):
                item.stalled = True
                _add_ref(item, rules.rule_id("stall"))
                item.evidence["stall"] = {
                    "last_progress_at": fmt(last_progress),
                    "idle_days": idle_days,
                    "stall_days": rules.data["stall"]["stall_days"],
                }
    if closure == "已修复待复测":
        claimed = rec.times.get("claimed_fixed_at") or rec.times.get("status_changed_at")
        if claimed is not None:
            wait = (now - claimed) // DAY
            if wait > int(rules.data["pause"]["retest_sla_days"]):
                retest_overdue = True
                _add_ref(item, rules.rule_id("pause"))
                item.evidence["retest_wait"] = {
                    "claimed_fixed_at": fmt(claimed),
                    "wait_days": wait,
                    "retest_sla_days": rules.data["pause"]["retest_sla_days"],
                }

    # ---- 升级（E-01/E-02）----
    ctx = {
        "overdue_days": item.overdue_days if item.overdue else 0,
        "stalled": item.stalled,
        "retest_overdue": retest_overdue,
        "regression": regression,
        "reopen_count": rec.reopen_count + (1 if regression and rec.reopen_count == 0 else 0),
    }
    best = "L0"
    for rule in rules.escalation_rules:
        if _match(rule["when"], ctx):
            item.escalation_rules.append(rule["id"])
            if rules.level_rank(rule["level"]) > rules.level_rank(best):
                best = rule["level"]
    if rec.assumption:
        item.evidence["source_assumption"] = rec.assumption
    if item.escalation_rules:
        _add_ref(item, rules.rule_id("escalation"))
    item.escalation_level = best
    item.evidence["escalation_context"] = ctx
    return item


def _match(when: dict[str, Any], ctx: dict[str, Any]) -> bool:
    for cond, expected in when.items():
        if cond.endswith("_gte"):
            if not ctx.get(cond[:-4], 0) >= expected:
                return False
        elif cond.endswith("_gt"):
            if not ctx.get(cond[:-3], 0) > expected:
                return False
        elif cond in ("stalled", "retest_overdue", "regression"):
            if bool(ctx.get(cond)) != bool(expected):
                return False
        else:
            return False
    return True

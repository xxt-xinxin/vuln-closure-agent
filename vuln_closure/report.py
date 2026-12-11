"""产出：跟踪报告（JSON + Markdown）与升级提醒。"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from .lifecycle import ItemResult

_LEVEL_ORDER = ["L3", "L2", "L1"]


def build_summary(items: list[ItemResult]) -> dict[str, Any]:
    status_counts = Counter(i.closure_status for i in items)
    level_counts = Counter(i.escalation_level for i in items)
    return {
        "tracked_items": len(items),
        "by_closure_status": dict(sorted(status_counts.items())),
        "overdue_items": sum(1 for i in items if i.overdue),
        "stalled_items": sum(1 for i in items if i.stalled),
        "by_escalation_level": dict(sorted(level_counts.items())),
    }


def build_alerts(items: list[ItemResult], rules_levels: dict[str, str]) -> list[dict[str, Any]]:
    alerts = []
    for it in items:
        if it.escalation_level == "L0":
            continue
        reasons = []
        if it.overdue:
            reasons.append(f"逾期 {it.overdue_days} 天")
        if it.stalled:
            reasons.append("停滞")
        if "REGRESSION" in it.flags:
            reasons.append("关闭后复测仍存在（回归）")
        if "REOPENED_AFTER_CLAIMED_FIX" in it.flags:
            reasons.append("声称修复但复测仍发现（重新打开）")
        if "NO_OWNER" in it.flags:
            reasons.append("无责任人")
        if it.evidence.get("retest_wait"):
            reasons.append("声称修复后复测超时")
        alerts.append({
            "level": it.escalation_level,
            "level_meaning": rules_levels.get(it.escalation_level, ""),
            "item_key": it.key,
            "finding_ids": it.finding_ids,
            "closure_status": it.closure_status,
            "reasons": reasons,
            "escalation_rules": it.escalation_rules,
        })
    alerts.sort(key=lambda a: (_LEVEL_ORDER.index(a["level"]) if a["level"] in _LEVEL_ORDER else 9, a["item_key"]))
    return alerts


def render_markdown(report: dict[str, Any]) -> str:
    run = report["run"]
    lines = [
        f"# 漏洞闭环跟踪报告（{run['case_id']}）",
        "",
        f"- 运行 ID：`{run['run_id']}`",
        f"- 触发方式：{run['trigger']}",
        f"- 判定基准时间（now）：{run['now']}",
        f"- 数据源：{run['source_kind']}",
        f"- 运行状态：**{run['run_status']}**",
        f"- 规则文件：`{run['rules_file']}`（sha256 `{run['rules_sha256'][:12]}…`）",
        "- 数据性质：全部为虚构/脱敏演示数据；规则阈值为演示假设，不是行业标准。",
        "",
    ]
    if run.get("source_error"):
        se = run["source_error"]
        lines += [
            "## 数据源异常",
            "",
            f"- 错误类型：`{se['kind']}`（{se['label']}）",
            f"- 描述：{se['message']}",
            f"- 处理：{se['handling']}",
            "",
        ]
    s = report["summary"]
    lines += [
        "## 汇总",
        "",
        f"- 跟踪项：{'未知（数据源失败）' if s['tracked_items'] is None else s['tracked_items']}",
        (f"- 逾期项：{s['overdue_items']}；停滞项：{s['stalled_items']}"
         if s.get("tracked_items") is not None else f"- {s.get('note', '')}"),
    ]
    if s.get("tracked_items") is not None:
        lines += [
            f"- 按闭环状态：{json.dumps(s['by_closure_status'], ensure_ascii=False)}",
            f"- 按升级级别：{json.dumps(s['by_escalation_level'], ensure_ascii=False)}",
        ]
    lines += [
        "",
        "## 跟踪明细",
        "",
        "| 去重键 | 记录 | 截止时间 | 闭环状态 | 逾期天数 | 复测结论 | 升级 | 标记 | 规则 |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for it in report["items"]:
        lines.append(
            f"| {it['key']} | {', '.join(it['finding_ids'])} | {it['due_at'] or '-'} | "
            f"{it['closure_status']} | {it['overdue_days'] if it['overdue'] else 0} | "
            f"{it['retest_verdict']} | {it['escalation_level']} | {', '.join(it['flags']) or '-'} | "
            f"{', '.join(it['rule_refs']) or '-'} |"
        )
    lines += ["", "## 升级提醒", ""]
    if report["alerts"]:
        for a in report["alerts"]:
            lines.append(
                f"- **{a['level']}**（{a['level_meaning']}）{a['item_key']}：{a['closure_status']}；"
                f"{'、'.join(a['reasons']) or '-'}；命中 {', '.join(a['escalation_rules'])}"
            )
    else:
        lines.append("- 无")
    if report.get("stale_previous_result"):
        st = report["stale_previous_result"]
        lines += ["", "## 上一次成功运行的结论（陈旧）", "",
                  f"- 来源运行：`{st['run_id']}`（判定基准时间 {st['now']}）",
                  f"- 汇总：{json.dumps(st['summary'], ensure_ascii=False)}",
                  f"- 说明：{st['note']}"]
    if report.get("explanation"):
        lines += ["", "## 解释（模型）", "", report["explanation"]]
    lines += [
        "",
        "## 证据说明",
        "",
        "- 每个跟踪项的 `evidence` 字段（见同目录 report.json）记录计算依据：起算字段、截止时间、复测记录、去重冲突等。",
        "- 本报告由确定性代码生成；本地 fixture 运行结果不代表 Agent 经 OctoBus 实际调用成功。",
        "",
    ]
    return "\n".join(lines)


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2, sort_keys=False)
        fh.write("\n")

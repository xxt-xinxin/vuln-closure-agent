"""业务闭环编排：触发 → 取数 → 校验/去重/生命周期/逾期判定 → 产出 → 留痕。"""
from __future__ import annotations

import hashlib
import json
import platform
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__
from .dedup import deduplicate
from .errors import SourceError
from .explainer import build_explainer
from .lifecycle import evaluate_group
from .normalize import normalize_record
from .report import build_alerts, build_summary, render_markdown, write_json
from .rules import Rules, load_rules
from .sources.base import DataSource
from .timeutil import fmt, parse_dt, tz_for

EXIT_OK = 0
EXIT_UNREACHABLE = 3
EXIT_UNAUTHORIZED = 4
EXIT_PROTOCOL = 5


@dataclass
class RunOutcome:
    report: dict[str, Any]
    run_record: dict[str, Any]
    out_dir: Path
    exit_code: int


def _sha(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, ensure_ascii=False, sort_keys=True, default=str).encode()).hexdigest()


def _load_last_success(state_path: Path) -> dict[str, Any] | None:
    if not state_path.exists():
        return None
    try:
        return json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def run_once(
    source: DataSource,
    now: datetime,
    out_root: Path,
    *,
    case_id: str = "adhoc",
    trigger: str = "manual",
    rules_path: str | Path | None = None,
    state_dir: Path | None = None,
    explain: bool = False,
) -> RunOutcome:
    rules: Rules = load_rules(rules_path)
    tz = tz_for(rules.data["meta"]["timezone"])
    if now.tzinfo is None:
        now = now.replace(tzinfo=tz)
    run_id = f"{case_id}-{now.strftime('%Y%m%dT%H%M%S%z')}"
    out_dir = Path(out_root) / run_id
    # 状态按“数据源类型”隔离：本地 fixture 与未来的 OctoBus 数据源不共用“上一次成功结论”
    state_dir = Path(state_dir) if state_dir else Path(out_root) / "_state" / source.kind
    state_path = state_dir / "last_success.json"

    steps: list[dict[str, Any]] = [{"step": "trigger", "trigger": trigger, "at_now": fmt(now)}]

    # ---- 取数 ----
    source_error: dict[str, Any] | None = None
    records_raw: list[dict[str, Any]] = []
    fetch_evidence: dict[str, Any] = {}
    exit_code = EXIT_OK
    try:
        fetched = source.fetch()
        records_raw = fetched.records
        fetch_evidence = fetched.evidence
        steps.append({"step": "fetch", "result": "ok", "record_count": len(records_raw), **fetch_evidence})
    except SourceError as exc:
        labels = rules.data["source_failure"]["kinds"]
        label = labels.get(exc.kind, "数据源异常")
        source_error = {"kind": exc.kind, "label": label, "message": str(exc), "detail": exc.detail}
        steps.append({"step": "fetch", "result": "error", "error_kind": exc.kind})
        exit_code = {"unreachable": EXIT_UNREACHABLE, "unauthorized": EXIT_UNAUTHORIZED}.get(exc.kind, EXIT_PROTOCOL)

    run_meta: dict[str, Any] = {
        "run_id": run_id,
        "case_id": case_id,
        "trigger": trigger,
        "now": fmt(now),
        "source_kind": source.kind,
        "rules_file": str(rules.path.name),
        "rules_version": rules.data["meta"].get("version"),
        "rules_sha256": rules.sha256,
        "agent_version": __version__,
        "python": platform.python_version(),
    }

    items_dicts: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    stale_from_last_success = None

    if source_error is None:
        # ---- 校验/归一化 ----
        normalized = [normalize_record(i, r, rules) for i, r in enumerate(records_raw)]
        steps.append({
            "step": "validate",
            "input_records": len(normalized),
            "incomplete_records": sum(1 for r in normalized if not r.is_valid),
        })
        # ---- 去重 ----
        groups = deduplicate(normalized, rules)
        steps.append({
            "step": "dedup",
            "input_records": len(normalized),
            "dedup_groups": len(groups),
            "merged_duplicates": sum(len(g.duplicates) for g in groups),
            "dedup_key": rules.data["dedup"]["key"],
        })
        # ---- 生命周期 / 逾期 / 升级 ----
        items = [evaluate_group(g, rules, now) for g in groups]
        steps.append({"step": "judge", "items": len(items)})
        items_dicts = [i.to_dict() for i in items]
        alerts = build_alerts(items, rules.data["escalation"]["levels"])
        run_meta["run_status"] = "成功"
        summary = build_summary(items)
    else:
        # F-01 失败不得输出“无漏洞/全部闭环”
        sf = rules.data["source_failure"]
        handling = "本次不产出闭环结论"
        last = _load_last_success(state_path) if sf.get("reuse_last_success_as_stale") else None
        if last:
            stale_from_last_success = {
                "run_id": last.get("run_id"),
                "now": last.get("now"),
                "note": "以下为上一次成功运行的结论，已陈旧，仅供参考",
                "summary": last.get("summary"),
            }
            handling += "；附上一次成功运行的陈旧结论"
        else:
            handling += "；没有可复用的上一次成功结论"
        source_error["handling"] = handling + "（规则 F-01：数据源失败不等于没有问题）"
        run_meta["run_status"] = f"失败-{source_error['label']}"
        run_meta["source_error"] = source_error
        summary = {
            "tracked_items": None,
            "note": "数据源失败，本次无法统计；不得解读为 0 个漏洞",
        }

    report: dict[str, Any] = {
        "run": run_meta,
        "summary": summary,
        "items": items_dicts,
        "alerts": alerts,
    }
    if stale_from_last_success:
        report["stale_previous_result"] = stale_from_last_success

    # ---- 模型解释（默认关闭）----
    explainer = build_explainer(rules, requested=explain)
    explanation = explainer.explain(report)
    report["explanation"] = explanation
    steps.append({"step": "explain", "explainer": explainer.name, "produced": explanation is not None})

    # ---- 留痕 ----
    write_json(out_dir / "report.json", report)
    (out_dir / "report.md").write_text(render_markdown(report), encoding="utf-8")
    write_json(out_dir / "alerts.json", alerts)
    if source_error is None:
        write_json(out_dir / "input_snapshot.json", records_raw)

    run_record = {
        "run": run_meta,
        "steps": steps + [
            {"step": "output", "files": ["report.json", "report.md", "alerts.json"]},
            {"step": "evidence", "files": ["run_record.json", "evidence.json"]},
        ],
        "exit_code": exit_code,
    }
    evidence = {
        "run_id": run_id,
        "fetch_evidence": fetch_evidence if source_error is None else {"error": source_error},
        "input_sha256": _sha(records_raw) if source_error is None else None,
        "rules_sha256": rules.sha256,
        "item_evidence": [
            {"key": it["key"], "closure_status": it["closure_status"], "rule_refs": it["rule_refs"],
             "evidence": it["evidence"]}
            for it in items_dicts
        ],
        "octobus_server_audit": {
            "available": False,
            "note": "OctoBus 服务端审计（数据目录下 access.log，NDJSON）只能由 OctoBus 服务端产生；"
                    "本程序不生成、不模拟该审计记录。本地 fixture 运行不能证明 Agent 经 OctoBus 实际调用。",
        },
    }
    write_json(out_dir / "run_record.json", run_record)
    write_json(out_dir / "evidence.json", evidence)

    if source_error is None:
        write_json(state_path, {"run_id": run_id, "now": fmt(now), "summary": summary})

    return RunOutcome(report=report, run_record=run_record, out_dir=out_dir, exit_code=exit_code)


def parse_now(value: str | None, rules_path: str | Path | None = None) -> datetime:
    rules = load_rules(rules_path)
    tz = tz_for(rules.data["meta"]["timezone"])
    if value is None:
        return datetime.now(tz).replace(microsecond=0)
    dt = parse_dt(value, tz)
    if dt is None:
        raise ValueError(f"无法解析 --now：{value}")
    return dt

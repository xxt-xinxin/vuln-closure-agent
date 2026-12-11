"""去重（D-01/D-02/D-03）。"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .normalize import NormalizedRecord, record_ref
from .rules import Rules
from .timeutil import fmt


@dataclass
class DedupGroup:
    key: tuple
    key_display: str
    primary: NormalizedRecord
    duplicates: list[NormalizedRecord] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    conflicts: list[dict[str, Any]] = field(default_factory=list)


def _key_for(rec: NormalizedRecord, rules: Rules) -> tuple[tuple, list[str]]:
    cfg = rules.data["dedup"]
    flags: list[str] = []
    parts = []
    for f in cfg["key"]:
        if f == "location":
            if rec.location is None:
                # D-01 location 缺失 => 退回 finding_id，不与其他记录合并
                fallback = cfg.get("location_missing_fallback", "finding_id")
                parts.append(f"<{fallback}:{getattr(rec, fallback, None) or rec.index}>")
                flags.append("LOCATION_MISSING_NO_MERGE")
                continue
            parts.append(rec.location)
        elif f == "component":
            parts.append(rec.component or "")
        else:
            parts.append(getattr(rec, f, None) or f"<{f}:missing:{rec.index}>")
    return tuple(parts), flags


def _order_time(rec: NormalizedRecord, rules: Rules):
    for f in rules.data["dedup"]["conflict_order_by"]:
        t = rec.times.get(f)
        if t is not None:
            return t
    return None


def _compare_content(a: NormalizedRecord, b: NormalizedRecord) -> list[str]:
    diffs = []
    for f in ("status", "due_at"):
        if getattr(a, f) != getattr(b, f):
            diffs.append(f)
    return diffs


def deduplicate(records: list[NormalizedRecord], rules: Rules) -> list[DedupGroup]:
    groups: dict[tuple, DedupGroup] = {}
    order: list[tuple] = []
    for rec in records:
        key, flags = _key_for(rec, rules)
        if key not in groups:
            groups[key] = DedupGroup(key=key, key_display=" / ".join(str(k) for k in key if k != ""), primary=rec)
            order.append(key)
        else:
            groups[key].duplicates.append(rec)
        for fl in flags:
            if fl not in groups[key].flags:
                groups[key].flags.append(fl)

    prio = rules.data["dedup"]["status_priority_on_tie"]

    def rank(rec: NormalizedRecord):
        t = _order_time(rec, rules)
        # 时间越新越优先；时间为空排最后
        t_key = t.timestamp() if t is not None else float("-inf")
        s_key = -(prio.index(rec.status) if rec.status in prio else len(prio))
        return (t_key, s_key)

    result = []
    for key in order:
        g = groups[key]
        members = [g.primary] + g.duplicates
        if len(members) > 1:
            members_sorted = sorted(members, key=rank, reverse=True)
            g.primary = members_sorted[0]
            g.duplicates = members_sorted[1:]
            for d in g.duplicates:
                diffs = _compare_content(g.primary, d)
                if diffs:
                    g.conflicts.append({
                        "primary": record_ref(g.primary),
                        "duplicate": record_ref(d),
                        "fields": diffs,
                        "primary_time": fmt(_order_time(g.primary, rules)),
                        "duplicate_time": fmt(_order_time(d, rules)),
                    })
                    if "DUPLICATE_CONFLICT" not in g.flags:
                        g.flags.append("DUPLICATE_CONFLICT")
            # 合并复测记录：不同记录里的复测都保留
            merged = list(g.primary.retests)
            for d in g.duplicates:
                for rt in d.retests:
                    if rt not in merged:
                        merged.append(rt)
            g.primary.retests = merged
        result.append(g)
    return result

"""记录校验与归一化（K-01/K-02/K-03、S-01）。"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .rules import Rules
from .timeutil import fmt, parse_dt, tz_for

_TIME_FIELDS = (
    "first_seen", "last_seen", "observed_at", "updated_at", "status_changed_at",
    "last_progress_at", "reopened_at", "claimed_fixed_at", "due_at", "retest_at",
)

# demo-findings proto 字段名优先；旧本地字段名作为别名兼容
_ALIASES = {"asset": ("asset", "asset_id"), "vulnerability": ("vulnerability", "vuln_key")}


def _pick(raw: dict[str, Any], names: tuple[str, ...], used: list[str]) -> str | None:
    for n in names:
        v = _clean_str(raw.get(n))
        if v is not None:
            if n != names[0]:
                used.append(f"{n}->{names[0]}")
            return v
    return None


@dataclass
class NormalizedRecord:
    index: int
    raw: dict[str, Any]
    finding_id: str | None
    asset: str | None
    vulnerability: str | None
    component: str | None
    location: str | None
    status: str | None
    due_at: Any = None
    assumption: str | None = None
    field_aliases_used: list[str] = field(default_factory=list)
    times: dict[str, Any] = field(default_factory=dict)
    retests: list[dict[str, Any]] = field(default_factory=list)
    reopen_count: int = 0
    missing_critical: list[str] = field(default_factory=list)
    missing_important: list[str] = field(default_factory=list)
    invalid_fields: list[str] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        return not self.missing_critical and not self.invalid_fields


def _clean_str(v: Any) -> str | None:
    if v is None:
        return None
    s = str(v).strip()
    return s or None


def normalize_record(index: int, raw: dict[str, Any], rules: Rules) -> NormalizedRecord:
    tz = tz_for(rules.data["meta"]["timezone"])
    used: list[str] = []
    rec = NormalizedRecord(
        index=index,
        raw=raw,
        finding_id=_clean_str(raw.get("finding_id")),
        asset=_pick(raw, _ALIASES["asset"], used),
        vulnerability=_pick(raw, _ALIASES["vulnerability"], used),
        component=_clean_str(raw.get("component")),
        location=_clean_str(raw.get("location")),
        status=None,
        assumption=_clean_str(raw.get("assumption")),
        field_aliases_used=used,
    )
    # S-01 状态归一化：无法识别 => 不猜测，记为无效
    st_raw = _clean_str(raw.get("status"))
    if st_raw is not None:
        rec.status = rules.normalize_status(st_raw)
        if rec.status is None:
            rec.invalid_fields.append(f"status={st_raw}")

    for f in _TIME_FIELDS:
        v = raw.get(f)
        if v in (None, ""):
            rec.times[f] = None
            continue
        dt = parse_dt(v, tz)
        rec.times[f] = dt
        if dt is None:
            rec.invalid_fields.append(f"{f}=无法解析的时间")

    for rt in raw.get("retests") or []:
        if not isinstance(rt, dict):
            rec.invalid_fields.append("retests=元素不是对象")
            continue
        rec.retests.append({
            "at": parse_dt(rt.get("at"), tz),
            "result": _clean_str(rt.get("result")),
            "method": _clean_str(rt.get("method")),
            "evidence_ref": _clean_str(rt.get("evidence_ref")),
        })
    # demo-findings proto：单次复测，字段为 retest_result / retest_at / evidence_ref，没有复测方式
    if not rec.retests and (_clean_str(raw.get("retest_result")) is not None):
        rec.retests.append({
            "at": rec.times.get("retest_at"),
            "result": _clean_str(raw.get("retest_result")),
            "method": None,
            "evidence_ref": _clean_str(raw.get("evidence_ref")),
        })
    rec.due_at = rec.times.get("due_at")
    try:
        rec.reopen_count = int(raw.get("reopen_count") or 0)
    except (TypeError, ValueError):
        rec.invalid_fields.append("reopen_count=非整数")

    # K-01 / K-02 缺失检查；K-03 不用默认值填补
    values = {
        "finding_id": rec.finding_id, "asset": rec.asset, "vulnerability": rec.vulnerability,
        "status": rec.status if st_raw is not None else None,
        "first_seen": rec.times.get("first_seen"),
        "due_at": rec.due_at,
        "last_seen": rec.times.get("last_seen"),
        "last_updated": rec.times.get("updated_at"),
    }
    rec.missing_critical = [f for f in rules.critical_fields if values.get(f) is None]
    rec.missing_important = [f for f in rules.important_fields if values.get(f) is None]
    return rec


def record_ref(rec: NormalizedRecord) -> str:
    return rec.finding_id or f"<第{rec.index + 1}条记录，无finding_id>"

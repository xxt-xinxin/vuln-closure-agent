"""时间解析：统一转为带时区的 datetime；无时区的时间按规则文件 meta.timezone 解释。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

_TZ_OFFSETS = {"Asia/Shanghai": 8, "UTC": 0}


def tz_for(name: str) -> timezone:
    if name in _TZ_OFFSETS:  # 不依赖系统 tzdata，保证容器内可复现
        return timezone(timedelta(hours=_TZ_OFFSETS[name]), name)
    raise ValueError(f"不支持的时区：{name}（仅内置 Asia/Shanghai、UTC）")


def parse_dt(value, default_tz: timezone) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        s = str(value).strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(s)
        except ValueError:
            try:
                dt = datetime.strptime(s, "%Y-%m-%d")
            except ValueError:
                return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=default_tz)
    return dt


def fmt(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None

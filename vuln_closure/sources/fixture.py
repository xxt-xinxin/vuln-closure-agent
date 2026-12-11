"""本地 fixture 数据源：从 JSON 文件读取虚构演示记录，用于本地测试。

fixture 文件格式：
{
  "case_id": "...",
  "simulated_source_error": null | "unreachable" | "unauthorized",
  "records": [ {...}, ... ]
}

注意：simulated_source_error 是**本地模拟**的故障，用于测试错误分类与降级逻辑；
它不代表对真实 OctoBus 的任何观测。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..errors import SourceUnauthorizedError, SourceUnreachableError
from .base import DataSource, FetchResult


class FixtureDataSource(DataSource):
    kind = "local_fixture"

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def load_document(self) -> dict[str, Any]:
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
        except FileNotFoundError as exc:
            raise SourceUnreachableError(f"fixture 文件不存在：{self.path}") from exc
        except json.JSONDecodeError as exc:
            raise SourceUnreachableError(f"fixture 文件无法解析：{self.path}: {exc}") from exc
        return doc

    def fetch(self) -> FetchResult:
        doc = self.load_document()
        simulated = doc.get("simulated_source_error")
        if simulated == "unreachable":
            raise SourceUnreachableError("本地模拟：数据源不可达", detail={"simulated": True})
        if simulated == "unauthorized":
            raise SourceUnauthorizedError("本地模拟：无权限访问数据源", detail={"simulated": True})
        records = doc.get("records", [])
        if not isinstance(records, list):
            raise SourceUnreachableError("fixture 中 records 不是列表")
        return FetchResult(
            records=records,
            source_kind=self.kind,
            evidence={
                "source_kind": self.kind,
                "fixture": self.path.name,
                "record_count": len(records),
                "simulated": True,
            },
        )

"""规则加载、规则被代码实际引用、YAML 子集解析器与其他单元测试。"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vuln_closure import mini_yaml  # noqa: E402
from vuln_closure.pipeline import run_once  # noqa: E402
from vuln_closure.rules import RulesError, load_rules  # noqa: E402
from vuln_closure.sources import FixtureDataSource  # noqa: E402

TZ = timezone(timedelta(hours=8))
NOW = datetime(2026, 12, 9, 9, 0, tzinfo=TZ)
FIXTURES = ROOT / "fixtures"


class MiniYamlTest(unittest.TestCase):
    def test_subset(self):
        doc = """
# 注释
a: 1
b: text
c: "quoted # not comment"
d: [x, y, 3]
e:
  - one
  - k: v
    n: 2
f:
  g: true
  h: null
"""
        self.assertEqual(mini_yaml.loads(doc), {
            "a": 1, "b": "text", "c": "quoted # not comment", "d": ["x", "y", 3],
            "e": ["one", {"k": "v", "n": 2}], "f": {"g": True, "h": None},
        })

    def test_rejects_unsupported(self):
        with self.assertRaises(mini_yaml.YamlSubsetError):
            mini_yaml.loads("a: |\n  multi\n")

    def test_matches_pyyaml_if_available(self):
        try:
            import yaml  # type: ignore
        except ImportError:
            self.skipTest("PyYAML 未安装，跳过对照")
        text = (ROOT / "knowledge" / "rules.yaml").read_text(encoding="utf-8")
        self.assertEqual(mini_yaml.loads(text), yaml.safe_load(text))


class RulesTest(unittest.TestCase):
    def test_rules_load_and_validate(self):
        rules = load_rules()
        self.assertEqual(rules.data["sla"]["basis"], "source_due_at")
        self.assertEqual(rules.normalize_status("FIX_PENDING_RETEST"), "fixed_pending_retest")
        self.assertEqual(rules.normalize_status("IN_PROGRESS"), "fixing")
        self.assertEqual(rules.normalize_status("已修复待复测"), "fixed_pending_retest")
        self.assertIsNone(rules.normalize_status("已挂起-待定"))

    def test_invalid_rules_rejected(self):
        bad = (ROOT / "knowledge" / "rules.yaml").read_text(encoding="utf-8").replace(
            "basis: source_due_at", "basis: computed_from_severity")
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "rules.yaml"
            p.write_text(bad, encoding="utf-8")
            with self.assertRaises(RulesError):
                load_rules(p)

    def test_rules_are_actually_consumed(self):
        """修改规则文件中的停滞阈值，输出必须随之变化 —— 证明规则被代码实际引用，而非只写在文档里。"""
        original = (ROOT / "knowledge" / "rules.yaml").read_text(encoding="utf-8")
        changed = original.replace("stall_days: 7", "stall_days: 30")
        self.assertNotEqual(original, changed)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "rules.yaml"
            p.write_text(changed, encoding="utf-8")
            base = run_once(FixtureDataSource(FIXTURES / "case03_overdue.json"), NOW, Path(tmp) / "a",
                            case_id="base", state_dir=Path(tmp) / "sa")
            alt = run_once(FixtureDataSource(FIXTURES / "case03_overdue.json"), NOW, Path(tmp) / "b",
                           case_id="alt", rules_path=p, state_dir=Path(tmp) / "sb")
            self.assertTrue(base.report["items"][0]["stalled"])
            self.assertFalse(alt.report["items"][0]["stalled"])
            self.assertEqual(base.report["items"][0]["escalation_level"], "L3")
            self.assertEqual(alt.report["items"][0]["escalation_level"], "L2")
            self.assertNotEqual(base.report["run"]["rules_sha256"], alt.report["run"]["rules_sha256"])

    def test_due_day_boundary_not_overdue(self):
        """截止时刻当天不算逾期（now > due 才逾期）。"""
        rec = {"records": [{"finding_id": "DEMO-B-1", "asset_id": "demo-a", "vuln_key": "DEMO-V",
                            "location": "tcp/1", "status": "OPEN",
                            "due_at": "2026-12-09T09:00:00+08:00", "first_seen": "2026-12-06T09:00:00+08:00",
                            "last_progress_at": "2026-12-08T09:00:00+08:00"}]}
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "b.json"
            f.write_text(json.dumps(rec), encoding="utf-8")
            on_due = run_once(FixtureDataSource(f), NOW, Path(tmp) / "o1", case_id="on-due",
                              state_dir=Path(tmp) / "s1")
            after = run_once(FixtureDataSource(f), NOW + timedelta(minutes=1), Path(tmp) / "o2",
                             case_id="after-due", state_dir=Path(tmp) / "s2")
            self.assertFalse(on_due.report["items"][0]["overdue"])
            self.assertTrue(after.report["items"][0]["overdue"])

    def test_missing_due_at_is_not_reported_as_not_overdue(self):
        """due_at 缺失时不推算截止时间：标记 DUE_AT_MISSING，逾期结论为“无法判定”。"""
        rec = {"records": [{"finding_id": "DEMO-U-1", "asset": "demo-a", "vulnerability": "DEMO-V",
                            "location": "tcp/1", "status": "open",
                            "first_seen": "2026-08-01T09:00:00+08:00"}]}
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "u.json"
            f.write_text(json.dumps(rec), encoding="utf-8")
            out = run_once(FixtureDataSource(f), NOW, Path(tmp) / "o", case_id="no-due",
                           state_dir=Path(tmp) / "s")
            item = out.report["items"][0]
            self.assertEqual(item["closure_status"], "跟踪中")
            self.assertIn("DUE_AT_MISSING", item["flags"])
            self.assertEqual(item["evidence"]["age_basis"]["overdue_verdict"], "逾期无法判定")

    def test_proto_not_found_without_method_is_insufficient(self):
        """demo-findings 不记录复测方式：not_found 不能当作可信已修复。"""
        rec = {"records": [{"finding_id": "DEMO-P-1", "asset": "demo-a", "vulnerability": "DEMO-V",
                            "component": "demo-lib", "location": "tcp/1", "status": "FIX_PENDING_RETEST",
                            "first_seen": "2026-12-01T09:00:00+08:00",
                            "due_at": "2026-12-20T09:00:00+08:00",
                            "retest_result": "not_found", "retest_at": "2026-12-08T09:00:00+08:00"}]}
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "p.json"
            f.write_text(json.dumps(rec), encoding="utf-8")
            out = run_once(FixtureDataSource(f), NOW, Path(tmp) / "o", case_id="proto-nf",
                           state_dir=Path(tmp) / "s")
            item = out.report["items"][0]
            self.assertEqual(item["retest_verdict"], "证据不足")
            self.assertNotEqual(item["closure_status"], "已闭环")

    def test_regression_after_closed(self):
        rec = {"records": [{"finding_id": "DEMO-R-1", "asset_id": "demo-a", "vuln_key": "DEMO-V",
                            "location": "tcp/1", "status": "closed",
                            "first_seen": "2026-12-01T09:00:00+08:00",
                            "retests": [{"at": "2026-12-08T09:00:00+08:00", "result": "still_present",
                                         "method": "authenticated_scan"}]}]}
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "r.json"
            f.write_text(json.dumps(rec), encoding="utf-8")
            out = run_once(FixtureDataSource(f), NOW, Path(tmp) / "o", case_id="regression",
                           state_dir=Path(tmp) / "s")
            item = out.report["items"][0]
            self.assertEqual(item["closure_status"], "重新打开")
            self.assertIn("REGRESSION", item["flags"])
            self.assertEqual(item["escalation_level"], "L2")


if __name__ == "__main__":
    unittest.main()

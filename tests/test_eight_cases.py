"""8 类最小测试用例：正常发现、重复记录、逾期未修、复测仍存在、复测通过、
关键字段缺失、OctoBus 不可达、无权限。

固定判定基准时间来自 fixtures/cases.json（2026-12-09T09:00:00+08:00），保证可复现。
所有数据均为虚构演示数据；用例 07/08 是**本地模拟**的数据源故障。
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vuln_closure.pipeline import parse_now, run_once  # noqa: E402
from vuln_closure.sources import FixtureDataSource, OctoBusDataSource  # noqa: E402

FIXTURES = ROOT / "fixtures"


def load_cases():
    return json.loads((FIXTURES / "cases.json").read_text(encoding="utf-8"))["cases"]


def subset_match(expected, actual, path="$") -> list[str]:
    """expected 是 actual 的子集即通过；返回差异描述列表。列表要求长度一致、逐项子集匹配。"""
    diffs: list[str] = []
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return [f"{path}: 期望对象，实际 {type(actual).__name__}"]
        for k, v in expected.items():
            if k not in actual:
                diffs.append(f"{path}.{k}: 实际结果中缺少该字段")
            else:
                diffs += subset_match(v, actual[k], f"{path}.{k}")
    elif isinstance(expected, list):
        if not isinstance(actual, list) or len(expected) != len(actual):
            return [f"{path}: 期望列表长度 {len(expected)}，实际 {actual!r}"]
        for i, (e, a) in enumerate(zip(expected, actual)):
            diffs += subset_match(e, a, f"{path}[{i}]")
    else:
        if expected != actual:
            diffs.append(f"{path}: 期望 {expected!r}，实际 {actual!r}")
    return diffs


class EightCasesTest(unittest.TestCase):
    def _run_case(self, case):
        expected = json.loads((FIXTURES / case["expected"]).read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            outcome = run_once(
                FixtureDataSource(FIXTURES / case["fixture"]),
                parse_now(case["now"]),
                Path(tmp) / "runs",
                case_id=case["case_id"],
                trigger="unittest",
                state_dir=Path(tmp) / "state",
            )
            files = {p.name for p in outcome.out_dir.iterdir()}
            for f in expected.get("expected_output_files", []):
                self.assertIn(f, files, f"{case['case_id']}: 缺少输出文件 {f}")
            actual = {
                "run_status": outcome.report["run"]["run_status"],
                "exit_code": outcome.exit_code,
                "summary": outcome.report["summary"],
                "items": outcome.report["items"],
                "alerts": outcome.report["alerts"],
                "source_error": outcome.report["run"].get("source_error"),
            }
            diffs = subset_match(expected["expect"], actual)
            self.assertEqual(diffs, [], f"{case['case_id']}（{case['name']}）不符合预期：\n" + "\n".join(diffs))


def _make_case_test(case):
    def test(self):
        self._run_case(case)
    test.__doc__ = f"{case['name']}（{case['case_id']}）"
    return test


for _case in load_cases():
    setattr(EightCasesTest, f"test_{_case['case_id']}", _make_case_test(_case))


class FailureHandlingTest(unittest.TestCase):
    def test_failure_cases_are_distinct_and_never_clean(self):
        """不可达与无权限必须区分；两者都不能输出“0 个漏洞”。"""
        kinds = {}
        for case in load_cases():
            if case["case_id"] in ("case07_octobus_unreachable", "case08_unauthorized"):
                with tempfile.TemporaryDirectory() as tmp:
                    outcome = run_once(FixtureDataSource(FIXTURES / case["fixture"]), parse_now(case["now"]),
                                       Path(tmp), case_id=case["case_id"], state_dir=Path(tmp) / "s")
                    kinds[case["case_id"]] = outcome.report["run"]["source_error"]["kind"]
                    self.assertIsNone(outcome.report["summary"]["tracked_items"])
                    self.assertEqual(outcome.report["items"], [])
        self.assertEqual(kinds["case07_octobus_unreachable"], "unreachable")
        self.assertEqual(kinds["case08_unauthorized"], "unauthorized")

    def test_stale_previous_result_reused_on_failure(self):
        """同一数据源先成功一次，再失败：失败报告应附上一次成功结论并标注陈旧。"""
        with tempfile.TemporaryDirectory() as tmp:
            out, state = Path(tmp) / "runs", Path(tmp) / "state"
            now = parse_now("2026-12-09T09:00:00+08:00")
            run_once(FixtureDataSource(FIXTURES / "case01_normal.json"), now, out,
                     case_id="seed", state_dir=state)
            failed = run_once(FixtureDataSource(FIXTURES / "case07_octobus_unreachable.json"), now, out,
                              case_id="after-failure", state_dir=state)
            self.assertIn("stale_previous_result", failed.report)
            self.assertEqual(failed.report["stale_previous_result"]["summary"]["tracked_items"], 1)

    def test_octobus_missing_config_fails_without_calling(self):
        """配置不完整：不发起调用，返回“不可达”，不输出“无漏洞”。"""
        import os
        saved = {k: os.environ.pop(k, None) for k in
                 ("CAP_GRPC_TARGET", "CAP_TOKEN", "VULN_OCTOBUS_CAPSET", "VULN_OCTOBUS_INSTANCE")}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                outcome = run_once(OctoBusDataSource(), parse_now("2026-12-09T09:00:00+08:00"), Path(tmp),
                                   case_id="octobus-missing-config", state_dir=Path(tmp) / "s")
                err = outcome.report["run"]["source_error"]
                self.assertEqual(err["kind"], "unreachable")
                self.assertIn("cap_token_set", err["detail"]["missing"])
                self.assertEqual(outcome.exit_code, 3)
                self.assertIsNone(outcome.report["summary"]["tracked_items"])
        finally:
            for k, v in saved.items():
                if v is not None:
                    os.environ[k] = v

    def test_octobus_grpcurl_mapping_and_error_classes(self):
        """模拟 grpcurl：camelCase 响应转 proto 字段名；权限错误与不可达分开。"""
        import os
        from types import SimpleNamespace
        from vuln_closure.errors import SourceUnauthorizedError
        saved = {k: os.environ.get(k) for k in
                 ("CAP_GRPC_TARGET", "CAP_TOKEN", "VULN_OCTOBUS_CAPSET", "VULN_OCTOBUS_INSTANCE")}
        os.environ.update({"CAP_GRPC_TARGET": "capproxy:7411", "CAP_TOKEN": "unit-test-placeholder",
                           "VULN_OCTOBUS_CAPSET": "demo-findings-agent", "VULN_OCTOBUS_INSTANCE": "demo-inst"})
        try:
            ok = SimpleNamespace(returncode=0, stderr="", stdout=json.dumps({"findings": [{
                "findingId": "DEMO-O-1", "asset": "demo-a", "vulnerability": "DEMO-V",
                "status": "OPEN", "firstSeen": "2026-12-01T09:00:00+08:00",
                "dueAt": "2026-12-08T09:00:00+08:00"}]}))
            src = OctoBusDataSource(runner=lambda *a, **k: ok)
            res = src.fetch()
            self.assertEqual(res.records[0]["finding_id"], "DEMO-O-1")
            self.assertEqual(res.records[0]["due_at"], "2026-12-08T09:00:00+08:00")
            cmd = src.build_command()
            self.assertIn("x-capability-sandbox-token: $CAP_TOKEN", " ".join(cmd))
            self.assertNotIn("unit-test-placeholder", " ".join(cmd))
            denied = SimpleNamespace(returncode=1, stdout="", stderr="Code: PermissionDenied\nMessage: nope")
            with self.assertRaises(SourceUnauthorizedError):
                OctoBusDataSource(runner=lambda *a, **k: denied).fetch()
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


if __name__ == "__main__":
    unittest.main()

"""命令行入口。

示例：
  python -m vuln_closure run --source fixture --fixture fixtures/case01_normal.json \
      --now 2026-12-09T09:00:00+08:00 --out runs
  python -m vuln_closure run-all-fixtures --out runs
  python -m vuln_closure run --source octobus      # 占位：未接通，返回失败
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .pipeline import parse_now, run_once
from .sources import FixtureDataSource, OctoBusDataSource

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"


def _source(args):
    if args.source == "fixture":
        if not args.fixture:
            raise SystemExit("--source fixture 需要 --fixture <文件>")
        return FixtureDataSource(args.fixture)
    return OctoBusDataSource()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="vuln_closure", description="漏洞闭环跟踪 Agent（本地骨架）")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="执行一轮闭环")
    r.add_argument("--source", choices=["fixture", "octobus"], default="fixture")
    r.add_argument("--fixture")
    r.add_argument("--now", help="判定基准时间，ISO 8601；不填则取当前时间")
    r.add_argument("--out", default=str(ROOT / "runs"))
    r.add_argument("--trigger", default="manual")
    r.add_argument("--rules")
    r.add_argument("--explain", action="store_true", help="请求模型解释（当前始终关闭）")

    a = sub.add_parser("run-all-fixtures", help="依次运行 fixtures/cases.json 中的全部用例")
    a.add_argument("--out", default=str(ROOT / "runs"))

    sub.add_parser("show-rules", help="显示规则文件加载结果（校验通过才会输出）")

    args = p.parse_args(argv)

    if args.cmd == "show-rules":
        from .rules import load_rules
        rules = load_rules()
        print(json.dumps({"path": str(rules.path), "sha256": rules.sha256,
                          "sections": list(rules.data.keys())}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "run":
        now = parse_now(args.now, args.rules)
        case_id = Path(args.fixture).stem if args.fixture else args.source
        outcome = run_once(_source(args), now, Path(args.out), case_id=case_id,
                           trigger=args.trigger, rules_path=args.rules, explain=args.explain)
        print(json.dumps({"run_status": outcome.report["run"]["run_status"],
                          "out_dir": str(outcome.out_dir), "exit_code": outcome.exit_code},
                         ensure_ascii=False))
        return outcome.exit_code

    if args.cmd == "run-all-fixtures":
        cases = json.loads((FIXTURES / "cases.json").read_text(encoding="utf-8"))
        # 用例 07/08 本身就是“数据源失败”场景：其退出码非 0 属于预期，不代表批量运行出错
        for c in cases["cases"]:
            now = parse_now(c["now"])
            sd = Path(args.out) / c["state_dir"] if c.get("state_dir") else None
            outcome = run_once(FixtureDataSource(FIXTURES / c["fixture"]), now, Path(args.out),
                               case_id=c["case_id"], trigger="fixture-batch", state_dir=sd)
            print(json.dumps({"case_id": c["case_id"], "run_status": outcome.report["run"]["run_status"],
                              "exit_code": outcome.exit_code, "out_dir": str(outcome.out_dir)},
                             ensure_ascii=False))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())

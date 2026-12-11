#!/usr/bin/env python3
"""规则引用检查：列出 knowledge/rules.yaml 中的规则 ID，并检查它们是否出现在代码中。

用途：对应 PDF §5.2 “声明的规则未被实际使用” 的自检。
注意：字符串出现只能说明代码里“提到”了该规则；规则参数是否真正影响输出，
由 tests/test_rules_and_units.py::test_rules_are_actually_consumed 通过修改规则验证。
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vuln_closure.rules import load_rules  # noqa: E402


def collect_rule_ids(data) -> set[str]:
    ids: set[str] = set()
    if isinstance(data, dict):
        if "id" in data and isinstance(data["id"], str):
            ids.add(data["id"])
        for v in data.values():
            ids |= collect_rule_ids(v)
    elif isinstance(data, list):
        for v in data:
            ids |= collect_rule_ids(v)
    return ids


def static_rule_ids(text: str) -> set[str]:
    """除 id 字段外，规则文件注释/说明中以 “X-00” 形式标注、且被代码引用的规则编号。"""
    return set(re.findall(r"\b([A-Z]-\d{2})\b", text))


def main() -> int:
    rules = load_rules()
    text = rules.path.read_text(encoding="utf-8")
    all_ids = collect_rule_ids(rules.data) | static_rule_ids(text)
    # 升级子规则（E-L1-... 等）没有单独的代码字面量：代码遍历 escalation.rules 列表并原样记录命中的 id
    sub_rules = {i for i in all_ids if re.match(r"^E-L\d-", i)}
    ids = all_ids - sub_rules
    code = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "vuln_closure").rglob("*.py"))
    missing = []
    for rid in sorted(ids):
        hits = len(re.findall(re.escape(rid) + r"(?![\w-])", code))
        print(f"{rid:24s} 代码中出现 {hits} 次")
        if hits == 0:
            missing.append(rid)
    if sub_rules:
        print(f"升级子规则 {len(sub_rules)} 条：由代码遍历 escalation.rules 统一消费 -> {', '.join(sorted(sub_rules))}")
    if missing:
        print("未在代码中出现的规则：", missing)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

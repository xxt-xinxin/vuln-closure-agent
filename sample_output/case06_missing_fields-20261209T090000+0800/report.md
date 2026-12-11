# 漏洞闭环跟踪报告（case06_missing_fields）

- 运行 ID：`case06_missing_fields-20261209T090000+0800`
- 触发方式：fixture-batch
- 判定基准时间（now）：2026-12-09T09:00:00+08:00
- 数据源：local_fixture
- 运行状态：**成功**
- 规则文件：`rules.yaml`（sha256 `0a3f4713994e…`）
- 数据性质：全部为虚构/脱敏演示数据；规则阈值为演示假设，不是行业标准。

## 汇总

- 跟踪项：4
- 逾期项：0；停滞项：0
- 按闭环状态：{"数据待补": 3, "跟踪中": 1}
- 按升级级别：{"L0": 4}

## 跟踪明细

| 去重键 | 记录 | 截止时间 | 闭环状态 | 逾期天数 | 复测结论 | 升级 | 标记 | 规则 |
|---|---|---|---|---|---|---|---|---|
| demo-asset-x-01 / <vulnerability:missing:0> / tcp/22 | DEMO-F-0051 | - | 数据待补 | 0 | 无复测 | L0 | DATA_INCOMPLETE | K-01, K-03 |
| demo-asset-x-02 / DEMO-CVE-0008 / tcp/22 | DEMO-F-0052 | - | 数据待补 | 0 | 无复测 | L0 | DATA_INCOMPLETE | K-01, K-03 |
| demo-asset-x-03 / DEMO-CVE-0009 / tcp/22 | DEMO-F-0053 | - | 数据待补 | 0 | 无复测 | L0 | DATA_INCOMPLETE | K-01, K-03 |
| demo-asset-x-04 / DEMO-CVE-0010 / tcp/22 | DEMO-F-0054 | 2027-03-01T09:00:00+08:00 | 跟踪中 | 0 | 无复测 | L0 | - | O-01, O-02 |

## 升级提醒

- 无

## 证据说明

- 每个跟踪项的 `evidence` 字段（见同目录 report.json）记录计算依据：起算字段、截止时间、复测记录、去重冲突等。
- 本报告由确定性代码生成；本地 fixture 运行结果不代表 Agent 经 OctoBus 实际调用成功。

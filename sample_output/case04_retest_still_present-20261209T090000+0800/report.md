# 漏洞闭环跟踪报告（case04_retest_still_present）

- 运行 ID：`case04_retest_still_present-20261209T090000+0800`
- 触发方式：fixture-batch
- 判定基准时间（now）：2026-12-09T09:00:00+08:00
- 数据源：local_fixture
- 运行状态：**成功**
- 规则文件：`rules.yaml`（sha256 `0a3f4713994e…`）
- 数据性质：全部为虚构/脱敏演示数据；规则阈值为演示假设，不是行业标准。

## 汇总

- 跟踪项：1
- 逾期项：1；停滞项：1
- 按闭环状态：{"重新打开": 1}
- 按升级级别：{"L1": 1}

## 跟踪明细

| 去重键 | 记录 | 截止时间 | 闭环状态 | 逾期天数 | 复测结论 | 升级 | 标记 | 规则 |
|---|---|---|---|---|---|---|---|---|
| demo-asset-app-02 / DEMO-CVE-0004 / /api/v1/demo | DEMO-F-0031 | 2026-12-08T09:00:00+08:00 | 重新打开 | 1 | 复测仍存在 | L1 | REOPENED_AFTER_CLAIMED_FIX | R-01, S-02, O-03, O-01, O-02, T-01, E-01 |

## 升级提醒

- **L1**（提醒责任人）demo-asset-app-02 / DEMO-CVE-0004 / /api/v1/demo：重新打开；逾期 1 天、停滞、声称修复但复测仍发现（重新打开）；命中 E-L1-OVERDUE-ANY, E-L1-STALLED

## 证据说明

- 每个跟踪项的 `evidence` 字段（见同目录 report.json）记录计算依据：起算字段、截止时间、复测记录、去重冲突等。
- 本报告由确定性代码生成；本地 fixture 运行结果不代表 Agent 经 OctoBus 实际调用成功。

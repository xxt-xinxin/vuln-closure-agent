# 漏洞闭环跟踪 Agent（长亭科技 Agent 工程师实操考核 · 安全运营方向）

> **数据声明**：本仓库所有漏洞记录均为虚构/脱敏演示数据。规则阈值全部标注为「演示假设」或「通用经验」，不是行业标准，也没有真实工单统计支撑。
> **证据声明**：本地 fixture 运行结果只证明**确定性业务逻辑**正确，**不代表**“Agent 经 OctoBus 实际调用成功”。后者需要现场的 Agent-Compose 运行记录 + OctoBus 服务端审计（access.log）相互关联。现场这一关联已完成，见第 7.2 节。

## 1. 场景与目标

跟踪漏洞修复进度，识别逾期、停滞、复测未通过（重新打开）的项，按规则生成升级提醒，并保留每次运行的记录与证据。

业务闭环：**触发 → 取数 → 校验 / 去重 / 生命周期 / 逾期判定 → 产出（跟踪报告、升级提醒）→ 留痕（运行记录、证据）**。

## 2. 目录结构

```
vuln-closure-agent/
├── README.md                      本文件
├── agent-compose.yml              agent-compose 项目配置（已在 ECS 上校验通过并登记）
├── knowledge/
│   ├── rules.yaml                 机器可读规则（代码实际加载）
│   └── 知识与判据说明.md           人读版：判据、失效与误判经验、取舍、规则↔代码对应
├── ECS部署步骤.md                 放到 ECS 后的操作步骤（每步含目的、通过标志、停止条件）
├── vuln_closure/
│   ├── __main__.py                命令行入口（run / run-all-fixtures / show-rules）
│   ├── pipeline.py                闭环编排：触发→取数→判定→产出→留痕；数据源失败降级（F-01）
│   ├── sources/
│   │   ├── base.py                DataSource 接口与 FetchResult
│   │   ├── fixture.py             本地 fixture 数据源（可本地模拟不可达/无权限）
│   │   └── octobus.py             OctoBus 数据源：guest 内经 grpcurl → capproxy → OctoBus（已在 ECS 的 guest 内实测）
│   ├── errors.py                  SourceUnreachableError / SourceUnauthorizedError / SourceProtocolError
│   ├── normalize.py               字段校验、状态归一化（K、S-01）
│   ├── dedup.py                   去重与冲突消解（D 系列）
│   ├── lifecycle.py               生命周期、复测、逾期、停滞、升级判定（S-02、O、R、T、E）
│   ├── report.py                  跟踪报告（JSON/Markdown）与升级提醒
│   ├── explainer.py               模型解释接口（默认关闭，不调用任何模型）
│   ├── rules.py                   规则加载与校验
│   ├── mini_yaml.py               受限 YAML 子集解析器（仅标准库）
│   └── timeutil.py                时间解析（内置 Asia/Shanghai、UTC）
├── fixtures/
│   ├── cases.json                 8 类用例索引（固定 now = 2026-12-09T09:00:00+08:00）
│   ├── case01_normal.json … case08_unauthorized.json
│   └── expected/*.expected.json   每例的输入说明、预期状态、预期证据、可能误判、机器比对预期
├── tests/
│   ├── test_eight_cases.py        8 类用例自动化测试 + 失败区分/陈旧结论/OctoBus 取数测试
│   └── test_rules_and_units.py    规则加载、规则被实际消费、YAML 解析器、边界条件
└── scripts/rules_reference_check.py  规则 ID 是否在代码中出现的自检
```

## 3. 本地运行（不依赖现场 ECS）

要求：Python 3.11+，**无第三方依赖**。

```bash
cd vuln-closure-agent

# 运行 8 类用例
python3 -m vuln_closure run-all-fixtures --out runs

# 运行单个用例并固定判定基准时间
python3 -m vuln_closure run --source fixture --fixture fixtures/case03_overdue.json \
    --now 2026-12-09T09:00:00+08:00 --out runs

# OctoBus 数据源（guest 内经 grpcurl → capproxy。已在 ECS 的 guest 内实测成功。缺少 CAP_GRPC_TARGET/CAP_TOKEN/capset/instance 时不发起调用，返回“失败-数据源不可达”，退出码 3）
python3 -m vuln_closure run --source octobus --now 2026-12-09T09:00:00+08:00 --out runs

# 自动化测试
python3 -m unittest discover -s tests -v

# 规则引用自检
python3 scripts/rules_reference_check.py
```

退出码：0 成功；3 数据源不可达；4 无权限；5 协议异常。

每次运行在 `runs/<run_id>/` 下生成：

| 文件 | 内容 |
|---|---|
| `report.json` / `report.md` | 跟踪报告：运行状态、汇总、每个跟踪项的闭环状态/逾期/升级/标记/命中规则/证据 |
| `alerts.json` | 升级提醒（L1/L2/L3） |
| `input_snapshot.json` | 本次输入记录快照（仅取数成功时） |
| `run_record.json` | 运行记录：触发方式、各步骤结果、退出码 |
| `evidence.json` | 证据：取数证据、输入与规则文件 sha256、每项判定依据、OctoBus 服务端审计状态（固定为不可用，不伪造） |

## 4. 设计说明

### 4.1 模块划分

```
触发（CLI / agent-compose scheduler）
   │
   ▼
DataSource.fetch()  ── FixtureDataSource（本地）
   │                └─ OctoBusDataSource（grpcurl → capproxy → OctoBus，已在 ECS 的 guest 内实测）
   ▼
normalize（字段校验 / 归一化）→ dedup（去重）→ lifecycle（生命周期/复测/逾期/停滞/升级）
   ▼
report（跟踪报告 + 升级提醒） + run_record / evidence（留痕）
   │
   └─ explainer（模型解释，默认关闭）
```

### 4.2 LLM 与脚本分工

| 环节 | 由谁完成 | 理由 |
|---|---|---|
| 取数、字段校验、状态归一化、去重、逾期计算、复测判定、升级分级、报告格式 | **代码**（确定性） | 可确定性计算，结果可复现、可审计 |
| 对已得出结论的文字解释、面向负责人的摘要 | 模型（接口预留，默认关闭） | 属于表达与归纳；但不得修改判定结果 |
| 语义模糊的备注理解（例如修复说明是否可信） | 未来可由模型辅助，结论仍需代码规则与证据确认 | 避免模型直接生成未经核验的结论 |

### 4.3 为什么必须经 OctoBus

- OctoBus 以 **service → instance → capset → method** 组织能力，capset 显式选择暴露的方法并配置访问令牌；agent-compose 的 capproxy 在 sandbox 创建时绑定允许的 capset，guest 只能在授权 capset 内选实例。
- 绕过网关直连后端接口的问题：后端服务的凭据需要下发给 Agent；无法按 capset 做最小权限；缺少统一的服务端访问审计（OctoBus 在数据目录写 NDJSON `access.log`，记录协议、capset、service、instance、方法、状态、耗时等），事后无法证明“谁在何时调用了哪个能力”。
- 据官方集成说明：guest 只能通过 capproxy 以 gRPC 调用能力，OctoBus 的 MCP / Connect RPC / REST 端点不会代理进 sandbox；OctoBus token 只保存在 daemon，不注入 guest。

## 5. 知识判据说明（摘要）

完整内容见 [`knowledge/知识与判据说明.md`](./knowledge/知识与判据说明.md)。关键判据：

1. **年龄基准（O-02，通用经验）**：逾期起算只用 `first_seen`；`last_seen`/`updated_at` 会被重扫刷新，用它们会把老漏洞“洗新”导致逾期漏报。证据中记录被忽略字段的值。
2. **复测可信度分级（R-01，通用经验）**：只有人工验证、授权扫描能证明“已修复”；未授权扫描的“未发现”、版本号核对都不能单独证明已修复。任何方式看到“仍存在”都说明未修复。
3. **证据不足（R-04）**：inconclusive 或不可信方式的 fixed => 「需人工确认」，既不关闭也不重开。
4. **去重键（D-01）**：asset + vulnerability + component + location（demo-findings proto 字段名）；不加位置会把同主机不同端口的同类漏洞合并而漏报。
5. **关键字段缺失（K-03）**：转「数据待补」，禁止用默认值填补（例如缺 first_seen 用 updated_at 代替会低估漏洞年龄）。demo-findings 没有 severity 字段，截止时间取数据源 due_at；due_at 缺失时逾期结论为“无法判定”。
6. **数据源失败（F-01）**：不可达与无权限分开；失败时跟踪项为“未知”，不得输出“无漏洞”。

项目约束的最低业务规则（上一个 AI 对问题清单第 20 条的答复）已全部纳入：缺字段转人工复核；同一资产同一漏洞去重（本项目细化为加位置）；超过演示 SLA 且未关闭则逾期；声称修复但复测仍发现则重开；仅当复测证据支持时才能关闭。

**规则被代码实际引用的验证**：`tests/test_rules_and_units.py::test_rules_are_actually_consumed` 把规则文件中 critical 的 SLA 从 3 天改成 30 天，断言逾期结论随之改变；`scripts/rules_reference_check.py` 列出规则 ID 在代码中的出现情况。

## 6. 测试结果

固定判定基准时间：**2026-12-09T09:00:00+08:00**（Asia/Shanghai）。

| 用例 | 类别 | 预期 | 结果 |
|---|---|---|---|
| case01 | 正常发现 | 跟踪中，不逾期，L0 | 通过 |
| case02 | 重复记录 | 3 条 → 2 个跟踪项；冲突记录 DUPLICATE_CONFLICT；不同端口不合并 | 通过 |
| case03 | 逾期未修 | 逾期 7 天，停滞，L3 | 通过 |
| case04 | 复测仍存在 | 重新打开，逾期 1 天，L1（数据源无严重级别，按逾期天数） | 通过 |
| case05 | 复测未发现但方式未知 | 0041 not_found + 待复测 → 已修复待复测（证据不足）；0042 not_found + closed → 需人工确认 | 通过 |
| case06 | 关键字段缺失 | 3 条数据待补，1 条正常 | 通过 |
| case07 | OctoBus 不可达（本地模拟） | 失败-数据源不可达，退出码 3，跟踪项未知 | 通过 |
| case08 | 无权限（本地模拟） | 失败-无权限，退出码 4，跟踪项未知 | 通过 |

自动化测试（`python3 -m unittest discover -s tests -v`，2026-12-09 本地运行）：**共 22 个测试，22 个通过**（字段对齐到 demo-findings proto 之后重新运行）。其中 8 个对应 8 类用例；另有失败处理测试（不可达/无权限区分且不输出“0 个漏洞”、失败时附陈旧结论、OctoBus 配置缺失时不发起调用、模拟 grpcurl 的字段映射与权限错误分类）和规则/解析器/边界测试（含“修改规则文件后输出随之变化”）。输出保存在 `sample_output/unittest_result.txt`。

8 类用例的一轮运行产物保存在 `sample_output/<case_id>-20261209T090000+0800/`。
再次强调：这些都是本地 fixture 结果，不代表 Agent 经 OctoBus 实际调用成功。

每例的输入、预期状态、预期证据、可能误判见 `fixtures/expected/*.expected.json`。

## 7. 部署说明

ECS 上的项目目录：`/root/agent-engineer-assessment-mvp`。

### 7.1 服务器信息

| 项 | 值 |
|---|---|
| 服务器地址 | 8.154.43.203 |
| 用户名 | root |
| SSH 端口 | 22 |
| 考官 SSH 公钥 / `authorized_keys` | 按HR答复开放访问，不写入考官SSH公钥 |

### 7.2 agent-compose 与 OctoBus

- [x] agent-compose 与 OctoBus 均在运行。2026-12-11 服务器重启后，`docker ps` 显示两个容器都是 `Up 6 minutes`，没有手动启动。
- [x] agent-compose 到 OctoBus 的网关已连通。回读结果：地址 `http://octobus:9000`，token 已设置，status 为 ok；能力集为 `demo-findings-agent`。
- [x] 项目已放在 `/root/agent-engineer-assessment-mvp/vuln-closure-agent/`。`agent-compose.yml` 已在 ECS 上通过配置校验（退出码 0）。项目 `vuln-closure` 和定时触发器 `daily-vuln-closure` 已登记。
- [x] 成功的调度运行按提示在 guest 内执行项目的 Python 流程，并生成了报告。没有单独记录 guest 里的 `python3 --version`。
- [x] 调度运行 `d9bda2266188f84f6569d79c39fb6913a1a0375aa8d6fa23d3a1f28f0c800189` 的状态是 `succeeded`。开始时间 2026-12-11 01:03:55，结束时间 01:04:28（北京时间），约 33 秒，`exitCode` 为 0。这一轮是在修正模型地址范围之后，用 scheduler trigger 触发的。
- [x] 同一次运行的时间窗口内，OctoBus 服务端 `access.log` 在 2026-12-11 01:04:07（北京时间）记录了 `demo.v1.FindingService/ListDemoFindings`，`grpc_code` 为 `OK`。

定时配置写的是 UTC `0 1 * * *`，对应北京时间每天 09:00。12 月 10 日早上 9:00 的自动轮次曾经启动，但当时因模型地址问题失败。上面这一轮成功记录，不要和那次失败的自动轮次混为一谈。

### 7.3 现场已确认的接入点

现场使用的 `agent-compose.yml` 按 agent-compose v2607.10.0 校验通过。工作区类型是 `provider: local`，运行环境镜像写明为 `ghcr.io/chaitin/agent-compose-guest:v2607.10.0`，Agent 状态是 `status: enabled`，执行器是 `provider: codex`。

| 接入点 | 现场结果 |
|---|---|
| 定时触发 | 触发器 `daily-vuln-closure` 已登记并启用。成功的一轮运行了提示词里的 guest 内 Python 流程，并生成报告。 |
| 能力集绑定 | capset 为 `demo-findings-agent`。Gateway 已连通 OctoBus，回读 status 为 ok。 |
| 项目级 OctoBus | 不需要。OctoBus 地址和 token 由 daemon 侧 Capability Gateway 配置，项目文件里不写凭据。 |
| guest 内调用方式 | 项目代码在 guest 内通过 grpcurl 子进程，经 capproxy 调用 `ListDemoFindings`。 |
| 代码与输出挂载 | 项目目录作为 guest 的 `/workspace`。输出写到 bind 的 `/workspace/runs`。成功运行已生成报告。 |
| 模型凭据 | 上游模型为 `qwen3.7-plus`，协议 `responses`。`LLM_API_KEY` 已设置。供应商 `default` 的 `scope` 已改为 `system`。 |
| OctoBus 审计 | 数据目录中的 `access.log` 已看到与成功运行同一时刻的 `ListDemoFindings` 成功记录。 |

## 8. 问题复盘

> 实施过程中的 4 个实际问题。每条按现象、定位、解决、结果和改进方向记录。改进方向是后续可采取的做法，不表示这些改进都已经另行实施。

1. **OctoBus 与 agent-compose 镜像在 ECS 上拉取失败。**
   - 现象：部署所需的 OctoBus 镜像和 agent-compose 镜像，未能通过 ECS 直接拉取的方式取得。
   - 定位：ECS 直接从官方镜像仓库拉取镜像的通道不可用。官方镜像位于 `ghcr.io`，包括 `ghcr.io/chaitin/agent-compose`、`ghcr.io/chaitin/agent-compose-guest` 和 `ghcr.io/chaitin/octobus`。
   - 解决：绕开 ECS 直接拉取，改为先在本地拉取镜像，再上传到 ECS 并导入。已有记录写明：agent-compose 的 daemon 与 guest 镜像（linux/amd64）经 Mac 导出，通过 SCP 传到 ECS，两端 SHA-256 一致，随后执行 `docker load` 并检查。OctoBus 镜像同样采用本地拉取再上传到 ECS 的方式。
   - 结果：所需镜像进入 ECS，后续启动使用已经导入的镜像，不再依赖 ECS 当场从外网拉取。
   - 改进方向：部署前先确认 ECS 能否直接拉取官方镜像。不能直接拉取时，在可以访问镜像仓库的本地环境拉取并导出，上传后核对校验和再导入；启动时使用已导入镜像，避免再次向外拉取。

2. **检查脚本没有发出请求。**
   - 现象：CapabilityStatus 检查脚本报 Python 语法错误。
   - 定位：脚本里的 token 变量被替换成了未加引号的星号占位符，请求没有发出。
   - 解决：改为用文件交付脚本，运行前做静态检查。
   - 改进方向：不要把脚本贴进聊天框再复制，避免占位符替换把代码改坏。

3. **模型调用一直超时。**
   - 现象：调度运行大约 20 分钟后超时，上游返回空的 404。只改 `LLM_API_PROTOCOL` 没有修好。
   - 定位：数据库 `llm_provider` 中 `id=default` 的 `scope` 是 `env_default`。这个范围下，转发层不会给以 `/compatible-mode/v1` 结尾的地址补上 `/responses` 或 `/chat/completions`。
   - 解决：只把这一行的 `scope` 改成 `system`，不改密钥、地址和协议。
   - 结果：随后一轮调度运行 `d9bda2266188f84f6569d79c39fb6913a1a0375aa8d6fa23d3a1f28f0c800189` 在约 33 秒内 `succeeded`，`exitCode` 为 0。这一轮是修正后由调度器手动触发的，不是 12 月 10 日 09:00 的自动运行。
   - 改进方向：模型调用失败时，核对供应商的 `scope` 和实际请求路径，不只看协议配置项。

4. **项目第一次没有登记进去。**
   - 现象：执行登记后，项目列表是空的。
   - 定位：项目配置没有指定运行环境镜像，agent-compose 使用了自带默认镜像 `debian:bookworm-slim`，并尝试从外网拉取，随后超时。这和前面“部署镜像改由本地导入”不是同一件事：这里失败的是登记时误用了默认镜像。
   - 解决：在 `agent-compose.yml` 里写明使用服务器上已有的 `ghcr.io/chaitin/agent-compose-guest:v2607.10.0`，再登记。
   - 结果：项目 `vuln-closure` 和定时触发器 `daily-vuln-closure` 登记成功。
   - 改进方向：登记前在项目配置中固定运行环境镜像，不依赖默认镜像的外网拉取。

端到端佐证：成功的调度运行从 01:03:55 到 01:04:28（北京时间）。OctoBus `access.log` 在 01:04:07 记录了 `demo.v1.FindingService/ListDemoFindings`，结果 `OK`。两边时间对得上，所以这一轮 Agent 经 OctoBus 的调用有服务端审计。

## 9. 限制与证据缺口

- **PDF §5.2 看重真实历史案例/数据/样本统计支撑判据**。本项目目前只有虚构演示数据，没有获授权的脱敏历史材料，因此“源自真实数据的提炼”一项为**演示假设/未覆盖**的证据缺口。
- fixture 的字段名已按 `demo-findings` 的 proto 定义对齐（finding_id、asset、vulnerability、component、location、status、due_at、first_seen、last_seen、retest_result、retest_at、evidence_ref、assumption）。proto 中没有 severity、owner、复测方式字段，相关旧规则已调整或停用，见「字段对齐说明」。
- 用例 07/08 是本地模拟的数据源故障，用来验证失败时不输出“无漏洞”。现场的成功调用另见第 7.2 节：guest 内经 capproxy 调用 OctoBus，并且 `access.log` 有对应成功记录。
- 仓库内的模型解释接口 `vuln_closure/explainer.py` 默认关闭，没有接入模型实现。这和调度运行不是同一件事。调度运行由 Codex 转发到上游模型 `qwen3.7-plus`，负责按提示运行脚本并汇报，不改写代码判定。这一轮已经成功。
- 受限 YAML 解析器不支持多行字符串（`|`），因此不用于解析 `agent-compose.yml`。

## 10. 字段对齐说明（demo-findings proto）

| proto 字段 | 本项目处理 |
|---|---|
| finding_id | 关键字段 |
| asset / vulnerability | 关键字段；兼容旧名 asset_id / vuln_key |
| component | 参与去重键；缺失按空串 |
| location | 参与去重键 |
| status | 关键字段；接受 OPEN、IN_PROGRESS、FIX_PENDING_RETEST |
| due_at | 逾期判定的截止时间；缺失 => 标记 DUE_AT_MISSING，逾期“无法判定” |
| first_seen | 关键字段 |
| last_seen | 非关键；不用于判定截止时间（会被重扫刷新） |
| retest_result | present => 复测仍存在；not_found => 证据不足（没有复测方式） |
| retest_at / evidence_ref | 作为复测证据 |
| assumption | 原样写入证据 |

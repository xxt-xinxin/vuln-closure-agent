# ECS 部署步骤（漏洞闭环跟踪 Agent 项目包）

> 本文件只包含操作步骤。所有命令都不输出凭据；结果文件里如果出现 token 或 Key，请不要发回。
> 本步骤**不重启** agent-compose 和 OctoBus，**不重新导入镜像**。

## 第 1 步：上传并解压（在你的电脑上，用 VS Code）

1. 把我发给你的 `vuln-closure-agent-proto-aligned.zip` 下载到本地。
2. 在 VS Code 远程连接 ECS，打开目录 `/root/agent-engineer-assessment-mvp/`。
3. 把 zip 拖进这个目录。
4. 在 VS Code 的 ECS 终端执行：

```bash
cd /root/agent-engineer-assessment-mvp && unzip -o vuln-closure-agent-proto-aligned.zip && ls vuln-closure-agent
```

- 目的：把项目放到考核项目目录下。
- 通过标志：列出 `README.md`、`agent-compose.yml`、`vuln_closure`、`fixtures`、`knowledge`、`tests`。
- 停止条件：提示找不到 unzip 时停下告诉我，不要改装系统。

## 第 2 步：在 ECS 宿主机上跑本地测试（只读，不调用 OctoBus）

```bash
cd /root/agent-engineer-assessment-mvp/vuln-closure-agent && python3 -m unittest discover -s tests 2>&1 | tail -3 && python3 -m vuln_closure run-all-fixtures --out /tmp/vca-runs
```

- 目的：确认代码在 ECS 的 Python 版本上也能跑通 8 类用例。
- 通过标志：`Ran 22 tests` 和 `OK`；8 行结果里 case01–06 为“成功”，case07 退出码 3，case08 退出码 4。
- 停止条件：有 FAIL 或 ERROR 时，把完整输出保存成文件发我。

## 之后（下一步，先不要做）

在 guest 内执行一次：
`python3 -m vuln_closure run --source octobus --out /workspace/runs`

需要先从 guest 内 `/data/runtime/mpi/catalog.md` 读出 demo-findings 的 capset 和 instance 名称。做完后用 OctoBus 服务端 `access.log` 和 agent-compose 运行记录对照，才能证明“Agent 经 OctoBus 实际调用”。

#!/bin/bash
# 在 guest 内执行。只检查环境并尝试经 capproxy 读取 demo-findings。
# 不打印 CAP_TOKEN 的值。

set -u
echo "===== guest 环境 ====="
if command -v python3 >/dev/null 2>&1; then
  echo "python3: 有 ($(python3 --version 2>&1))"
else
  echo "python3: 没有"
fi
if command -v grpcurl >/dev/null 2>&1; then
  echo "grpcurl: 有"
else
  echo "grpcurl: 没有"
fi
if [ -n "${CAP_GRPC_TARGET:-}" ]; then echo "CAP_GRPC_TARGET: 已设置"; else echo "CAP_GRPC_TARGET: 未设置"; fi
if [ -n "${CAP_TOKEN:-}" ]; then echo "CAP_TOKEN: 已设置"; else echo "CAP_TOKEN: 未设置"; fi

echo
echo "===== /workspace 内容 ====="
ls -1 /workspace 2>/dev/null || echo "无法列出 /workspace"

echo
echo "===== 能力说明 catalog.md 中的 capset / instance ====="
CATALOG="/data/runtime/mpi/catalog.md"
if [ -f "$CATALOG" ]; then
  echo "catalog.md: 存在"
  grep -E 'Catalog:|x-octobus-capset|x-octobus-instance|ListDemoFindings' "$CATALOG" \
    | sed -E 's/(token|authorization|bearer)[=: ]+[^ ,|]*/\1=<redacted>/Ig' || echo "没有匹配到 capset/instance 字样"
else
  echo "catalog.md: 不存在"
fi

CAPSET=""
INSTANCE=""
if [ -f "$CATALOG" ]; then
  CAPSET="$(grep -oE 'x-octobus-capset[=:][[:space:]]*[A-Za-z0-9._-]+' "$CATALOG" | head -1 | sed -E 's/.*[=:][[:space:]]*//')"
  INSTANCE="$(grep -oE 'x-octobus-instance[=:][[:space:]]*[A-Za-z0-9._-]+' "$CATALOG" | head -1 | sed -E 's/.*[=:][[:space:]]*//')"
fi
echo "解析到的 capset: ${CAPSET:-无}"
echo "解析到的 instance: ${INSTANCE:-无}"

echo
echo "===== 经 OctoBus 读取漏洞记录 ====="
if [ -z "$CAPSET" ] || [ -z "$INSTANCE" ]; then
  echo "未发起读取：catalog 里没有同时解析到 capset 和 instance"
  exit 0
fi
if [ ! -d /workspace/vuln_closure ]; then
  echo "未发起读取：/workspace 里没有 vuln_closure 代码"
  exit 0
fi

export VULN_OCTOBUS_CAPSET="$CAPSET"
export VULN_OCTOBUS_INSTANCE="$INSTANCE"
cd /workspace
python3 -m vuln_closure run --source octobus --out /workspace/runs --trigger manual
echo "python 退出码: $?"

echo
echo "===== 本次输出目录 ====="
ls -1 /workspace/runs 2>/dev/null || echo "没有 /workspace/runs"

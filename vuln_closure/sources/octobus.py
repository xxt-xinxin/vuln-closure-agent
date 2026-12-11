"""OctoBus 数据源 —— 经 agent-compose capproxy 调用（guest 内使用 grpcurl）。

调用路径：
  guest 内本程序 -> grpcurl -> capproxy (CAP_GRPC_TARGET) -> OctoBus -> demo-findings

依据（agent-compose 设计文档 docs/design/octobus_integration.md）：
  - guest 连接 CAP_GRPC_TARGET，按 method_full_name 发起 gRPC 调用；
  - metadata 需要：
      x-capability-sandbox-token: <CAP_TOKEN>   （agent-compose 签发的沙箱凭据，只用于解析沙箱可访问的 capset）
      x-octobus-capset:   <capset_id>
      x-octobus-instance: <instance_id>          （业务方法必需，由 guest 从注入的 capability guide 中取得）
  - OctoBus 自身的 token 留在服务端，不进入 guest。
  - guest 镜像 Dockerfile 安装了 grpcurl。

安全约定：
  - CAP_TOKEN 只通过 grpcurl 进程的环境变量展开（grpcurl -H 'name: ${CAP_TOKEN}'），不出现在命令行参数里；
  - 本程序不打印、不写入任何凭据值，证据里只记录“是否设置”；
  - 不直连 OctoBus，不绕过 capproxy。

失败约定（F-01）：
  - 连接失败 / 超时 / grpcurl 不存在 => SourceUnreachableError
  - 认证或授权失败（Unauthenticated / PermissionDenied / 401 / 403）=> SourceUnauthorizedError
  - 响应不是约定结构 => SourceProtocolError
  失败时绝不返回空列表。
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any, Callable

from ..errors import SourceProtocolError, SourceUnauthorizedError, SourceUnreachableError
from .base import DataSource, FetchResult

DEFAULT_METHOD = "demo.v1.FindingService/ListDemoFindings"

_CAMEL = re.compile(r"(?<!^)(?=[A-Z])")


def _snake(key: str) -> str:
    return _CAMEL.sub("_", key).lower()


def normalize_keys(obj: Any) -> Any:
    """proto JSON 默认输出 camelCase（firstSeen），统一转成 proto 字段名（first_seen）。"""
    if isinstance(obj, dict):
        return {_snake(k): normalize_keys(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [normalize_keys(v) for v in obj]
    return obj


def classify_grpc_error(stderr: str) -> str:
    s = stderr.lower()
    if any(k in s for k in ("unauthenticated", "permissiondenied", "permission denied",
                            "unauthorized", "code = 16", "code = 7", " 401", " 403")):
        return "unauthorized"
    return "unreachable"


class OctoBusDataSource(DataSource):
    kind = "octobus_via_capproxy"

    ENV_TARGET = "CAP_GRPC_TARGET"
    ENV_TOKEN = "CAP_TOKEN"

    def __init__(
        self,
        capset_id: str | None = None,
        instance_id: str | None = None,
        method: str | None = None,
        timeout_s: float = 20.0,
        runner: Callable[..., subprocess.CompletedProcess] | None = None,
    ):
        self.capset_id = capset_id or os.environ.get("VULN_OCTOBUS_CAPSET", "")
        self.instance_id = instance_id or os.environ.get("VULN_OCTOBUS_INSTANCE", "")
        self.method = method or os.environ.get("VULN_OCTOBUS_METHOD", DEFAULT_METHOD)
        self.timeout_s = timeout_s
        self._runner = runner or subprocess.run

    def _config_presence(self) -> dict[str, bool]:
        return {
            "cap_grpc_target_set": bool(os.environ.get(self.ENV_TARGET)),
            "cap_token_set": bool(os.environ.get(self.ENV_TOKEN)),
            "capset_set": bool(self.capset_id),
            "instance_set": bool(self.instance_id),
            "grpcurl_available": shutil.which("grpcurl") is not None or self._runner is not subprocess.run,
        }

    def build_command(self) -> list[str]:
        """返回交给 bash 执行的命令。

        grpcurl 的 -H 不会展开环境变量，所以由 bash 展开 "$CAP_TOKEN"。
        命令文本里只有变量名；展开后的值会进入 grpcurl 的进程参数（已知局限，见 README）。
        """
        target = os.environ.get(self.ENV_TARGET, "")
        target = re.sub(r"^[a-z]+://", "", target.strip())
        parts = [
            "grpcurl", "-plaintext",
            "-max-time", str(int(self.timeout_s)),
            "-H", '"x-capability-sandbox-token: $' + self.ENV_TOKEN + '"',
            "-H", shlex.quote("x-octobus-capset: " + self.capset_id),
            "-H", shlex.quote("x-octobus-instance: " + self.instance_id),
            "-d", shlex.quote("{}"),
            shlex.quote(target),
            shlex.quote(self.method),
        ]
        return ["bash", "-c", " ".join(parts)]

    def fetch(self) -> FetchResult:
        present = self._config_presence()
        missing = [k for k, v in present.items() if not v]
        started = datetime.now(timezone.utc).isoformat(timespec="seconds")
        base_ev = {
            "call_path": "guest -> capproxy(CAP_GRPC_TARGET) -> OctoBus -> demo-findings",
            "method": self.method,
            "capset_id": self.capset_id or None,
            "instance_id": self.instance_id or None,
            "config_present": present,
            "started_at_utc": started,
        }
        if missing:
            raise SourceUnreachableError(
                "OctoBus 调用所需配置不完整，未发起调用",
                detail={**base_ev, "missing": missing},
            )
        cmd = self.build_command()
        try:
            proc = self._runner(cmd, capture_output=True, text=True, timeout=self.timeout_s + 5,
                                env=os.environ.copy())
        except FileNotFoundError:
            raise SourceUnreachableError("guest 内没有 grpcurl，未发起调用", detail=base_ev)
        except subprocess.TimeoutExpired:
            raise SourceUnreachableError("调用 capproxy 超时", detail=base_ev)

        stderr = proc.stderr or ""
        if proc.returncode != 0:
            kind = classify_grpc_error(stderr)
            # 只保留错误码/类别相关的短摘要，避免把任何凭据写进证据
            summary = _redact(stderr.strip())[:300]
            detail = {**base_ev, "grpcurl_exit_code": proc.returncode, "error_summary": summary}
            if kind == "unauthorized":
                raise SourceUnauthorizedError("capproxy/OctoBus 拒绝：无权限或凭据无效", detail=detail)
            raise SourceUnreachableError("capproxy/OctoBus 调用失败", detail=detail)

        try:
            payload = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            raise SourceProtocolError("响应不是 JSON", detail={**base_ev, "grpcurl_exit_code": 0})
        payload = normalize_keys(payload)
        findings = payload.get("findings") if isinstance(payload, dict) else None
        if findings is None and isinstance(payload, dict) and payload == {}:
            findings = []  # proto3 空 repeated 字段在 JSON 中省略
        if not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
            raise SourceProtocolError("响应中没有 findings 列表", detail=base_ev)
        ev = {
            **base_ev,
            "grpcurl_exit_code": 0,
            "record_count": len(findings),
            "data_note_present": bool(payload.get("data_note")),
            "audit_note": "本次调用是否被 OctoBus 记录，以 OctoBus 服务端 access.log 为准；本程序不生成审计记录",
        }
        return FetchResult(records=findings, source_kind=self.kind, evidence=ev)


def _redact(text: str) -> str:
    token = os.environ.get("CAP_TOKEN")
    if token:
        text = text.replace(token, "<redacted>")
    return re.sub(r"(?i)(token|authorization|bearer)([\"':=\s]+)\S+", r"\1\2<redacted>", text)

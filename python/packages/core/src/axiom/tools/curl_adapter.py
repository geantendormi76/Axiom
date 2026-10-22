# -*- coding: utf-8 -*-
"""
Invar 生产级 cURL 工具适配器 (Production Curl Tool Adapter)
基于操作系统原生 POSIX curl 实施高保真物理网络发包。
【Gate 2.5 凭据隔离升级】:
- OS 进程 argv 中 100% 无明文 Header，所有物理标头通过临时的安全配置文件 (-K) 注入 cURL；
- /proc/$PID/cmdline 与 ps aux 完全无法嗅探任何 Authorization/Cookie 等敏感凭证；
- 执行完毕后立即在 finally 块中物理销毁临时配置文件。
"""

import subprocess
import time
from contextvars import ContextVar
from dataclasses import dataclass
import tempfile
import os
import shlex
from urllib.parse import urlparse
from typing import Optional, Dict, Tuple, List
from pathlib import Path

from axiom.tools.contracts import (
    ToolRequest,
    ToolResult,
    ToolExecutionStatus,
    CapabilityEnforcementGate,
)
from axiom.tools.ratelimit import (
    get_global_concurrency_limiter,
    get_global_rate_limiter,
)
from axiom.brain.scope import ResearchScope, RoEEnforcementGate


@dataclass
class RequestCounter:
    """Per-task physical request counter (attempted/completed/failed).

    This counts actual `curl` subprocess starts at the single physical egress,
    including redirect hops and fresh-verification replays. It is not an event
    log and has no persistence; the caller reads it before trace finalization.
    """

    attempted: int = 0
    completed: int = 0
    failed: int = 0


_ACTIVE_REQUEST_COUNTER: ContextVar[Optional[RequestCounter]] = ContextVar(
    "axiom_request_counter", default=None
)


def begin_request_count() -> RequestCounter:
    counter = RequestCounter()
    _ACTIVE_REQUEST_COUNTER.set(counter)
    return counter


def clear_request_count() -> None:
    _ACTIVE_REQUEST_COUNTER.set(None)


def current_request_count() -> Optional[RequestCounter]:
    return _ACTIVE_REQUEST_COUNTER.get()


class CurlToolAdapter:
    """
    cURL 原子工具适配器：负责将强类型 ToolRequest 转换为受控的 curl 子进程物理执行
    """

    @classmethod
    def _build_command_pair(
        cls,
        request: ToolRequest,
        body_path: str,
        hdr_path: str,
        cfg_path: str,
        payload_path: Optional[str] = None
    ) -> Tuple[List[str], List[str]]:
        """构建成对的实际物理执行命令 (actual_cmd, 凭据经由 -K 注入) 与审计脱敏命令 (redacted_cmd)"""
        base_flags = [
            "curl", "-s", "-S",
            "-o", body_path,
            "-D", hdr_path,
            "-w", "%{http_code}|%{time_total}",
            "--max-time", str(request.policy.timeout_seconds),
            "-K", cfg_path
        ]

        if not request.policy.verify_tls:
            base_flags.append("--insecure")

        if request.spec.follow_redirects:
            base_flags.append("-L")

        if request.spec.proxy_url:
            base_flags.extend(["--proxy", request.spec.proxy_url])

        base_flags.extend(["-X", request.spec.method])

        actual_cmd = list(base_flags)
        if payload_path is not None:
            actual_cmd.extend(["--data-binary", f"@{payload_path}"])
        actual_cmd.append(request.spec.url)

        # 构造审计专用脱敏命令 (redacted_cmd 用于日志、追踪与展示)
        redacted_flags = [
            "curl", "-s", "-S",
            "--max-time", str(request.policy.timeout_seconds),
            "-X", request.spec.method
        ]
        redacted_headers = request.get_redacted_headers()
        for k in request.spec.headers:
            redacted_flags.extend(["-H", f"{k}: {redacted_headers[k]}"])
        if payload_path is not None:
            redacted_flags.extend(["--data-binary", "@<PAYLOAD_BYTES>"])
        redacted_flags.append(request.spec.url)

        return actual_cmd, redacted_flags

    @classmethod
    def execute(cls, request: ToolRequest, scope: Optional[ResearchScope] = None) -> ToolResult:
        # 0. 授权范围存在性门禁 (Fail-Closed)：缺失 scope 时在任何物理副作用之前拒绝。
        RoEEnforcementGate.assert_scope_present(scope)

        # 1. 物理网络触达前最后一毫秒执行 RoE 前置校验
        RoEEnforcementGate.assert_allowed(
            url=request.spec.url,
            method=request.spec.method,
            scope=scope
        )

        # 2. 技能工具能力上下文与准入校验 (Capability Enforcement Gate, Fail-Closed)
        #    门禁顺序约定：先证目标合法（授权范围 + RoE），再证工具被授权；两者均为物理
        #    执行前置条件，同时违反时确定性优先报告目标授权类异常。
        #    缺失 skill_context 不再静默放行，直接由能力门禁拒绝。
        CapabilityEnforcementGate.assert_skill_context_present(
            request.skill_context, tool_type=request.tool_type
        )
        allowed = getattr(request.skill_context, "allowed_tools", None)
        name = getattr(request.skill_context, "name", None)
        CapabilityEnforcementGate.assert_tool_allowed(
            tool_type=request.tool_type,
            allowed_tools=allowed,
            skill_name=name,
        )

        # 2. Scheme 白名单校验
        parsed_url = urlparse(request.spec.url)
        if parsed_url.scheme.lower() not in request.policy.allowed_schemes:
            raise ValueError(f"Scheme '{parsed_url.scheme}' not allowed by execution policy")

        # 2.5 全局出网节流（唯一物理出口处的进程级限速）：在门禁全部通过后、
        #     创建临时文件与派生进程之前执行，确保被拒绝的请求不占用节流配额。
        limiter = get_global_rate_limiter()
        if limiter is not None:
            limiter.wait()

        # 3. 准备响应体、响应头以及执行期专用的安全临时配置文件 (-K)
        body_fd, body_path = tempfile.mkstemp(prefix="invar_curl_body_")
        hdr_fd, hdr_path = tempfile.mkstemp(prefix="invar_curl_hdr_")
        cfg_fd, cfg_path = tempfile.mkstemp(prefix="invar_curl_cfg_")
        os.close(body_fd)
        os.close(hdr_fd)
        os.close(cfg_fd)

        # 严控权限为 0600 (仅当前用户只读写)
        os.chmod(cfg_path, 0o600)

        payload_path: Optional[str] = None
        if request.spec.payload_bytes is not None:
            p_fd, payload_path = tempfile.mkstemp(prefix="invar_curl_payload_")
            os.chmod(payload_path, 0o600)
            with os.fdopen(p_fd, "wb") as pf:
                pf.write(request.spec.payload_bytes)

        t_start = time.perf_counter()
        command_fp = request.compute_request_fingerprint()
        redacted_command_str = ""

        try:
            # 4. 将物理标头安全写入临时配置文件 (-K)，完全不进入进程 argv
            with open(cfg_path, "w", encoding="utf-8") as cf:
                for k, v in request.spec.headers.items():
                    clean_v = v.replace("\\", "\\\\").replace('"', '\\"')
                    cf.write(f'header = "{k}: {clean_v}"\n')

            # 5. 调用解耦的组装器构建命令
            actual_cmd, redacted_flags = cls._build_command_pair(
                request=request,
                body_path=body_path,
                hdr_path=hdr_path,
                cfg_path=cfg_path,
                payload_path=payload_path
            )

            redacted_command_str = " ".join(shlex.quote(c) for c in redacted_flags)

            # 2.6 全局并发闸门：限制同时在飞的物理请求数（不改变门禁顺序）。
            concurrency = get_global_concurrency_limiter()
            if concurrency is not None:
                concurrency.acquire()
            counter = current_request_count()
            if counter is not None:
                counter.attempted += 1
            try:
                proc = subprocess.run(
                    actual_cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=request.policy.timeout_seconds + 2
                )
            finally:
                if concurrency is not None:
                    concurrency.release()
            if counter is not None:
                counter.completed += 1
                if proc.returncode != 0:
                    counter.failed += 1
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0

            # 6. 读取物理原始字节
            raw_bytes = Path(body_path).read_bytes()
            headers_dict, last_status_code = cls._parse_dumped_headers(Path(hdr_path))

            meta_status_code = None
            if proc.stdout:
                stdout_parts = proc.stdout.strip().split("|")
                if len(stdout_parts) >= 1 and stdout_parts[0].isdigit():
                    meta_status_code = int(stdout_parts[0])

            effective_status_code = meta_status_code or last_status_code

            if proc.returncode != 0:
                status = ToolExecutionStatus.FAILED
                if proc.returncode == 28:
                    status = ToolExecutionStatus.TIMEOUT

                # 部分响应：连接超时/传输中断但已收到头与体时，保留观测到的状态码。
                # 状态仍标记 TIMEOUT/FAILED，status_code 只表达"服务端实际回了什么"。
                partial_status = (
                    effective_status_code
                    if (raw_bytes or headers_dict) and effective_status_code
                    else None
                )
                return ToolResult.create(
                    status=status,
                    raw_bytes=raw_bytes,
                    status_code=partial_status,
                    response_headers=headers_dict,
                    latency_ms=elapsed_ms,
                    redacted_command=redacted_command_str,
                    command_fingerprint=command_fp,
                    error_message=f"cURL error (code {proc.returncode}): {proc.stderr.strip()}"
                )

            return ToolResult.create(
                status=ToolExecutionStatus.SUCCESS,
                raw_bytes=raw_bytes,
                status_code=effective_status_code,
                response_headers=headers_dict,
                latency_ms=elapsed_ms,
                redacted_command=redacted_command_str,
                command_fingerprint=command_fp
            )

        except subprocess.TimeoutExpired:
            counter = current_request_count()
            if counter is not None:
                counter.failed += 1
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0
            return ToolResult.create(
                status=ToolExecutionStatus.TIMEOUT,
                raw_bytes=b"",
                status_code=None,
                latency_ms=elapsed_ms,
                redacted_command=redacted_command_str,
                command_fingerprint=command_fp,
                error_message=f"Execution timed out after {request.policy.timeout_seconds}s"
            )
        except Exception as exc:
            counter = current_request_count()
            if (
                counter is not None
                and counter.attempted > counter.completed + counter.failed
            ):
                counter.failed += 1
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0
            return ToolResult.create(
                status=ToolExecutionStatus.FAILED,
                raw_bytes=b"",
                status_code=None,
                latency_ms=elapsed_ms,
                redacted_command=redacted_command_str,
                command_fingerprint=command_fp,
                error_message=str(exc)
            )
        finally:
            for p in [body_path, hdr_path, cfg_path, payload_path]:
                if p and os.path.exists(p):
                    try:
                        os.unlink(p)
                    except OSError:
                        pass

    @classmethod
    def _parse_dumped_headers(cls, hdr_file: Path) -> Tuple[Dict[str, str], Optional[int]]:
        if not hdr_file.exists():
            return {}, None

        text = hdr_file.read_text(encoding="utf-8", errors="replace")
        normalized = text.replace("\r\n", "\n")
        valid_sections = [s.strip() for s in normalized.split("\n\n") if s.strip()]
        if not valid_sections:
            return {}, None

        target_section = valid_sections[-1]
        lines = target_section.splitlines()

        headers: Dict[str, str] = {}
        status_code = None

        if lines:
            first_line = lines[0].strip()
            parts = first_line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])

            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

        return headers, status_code

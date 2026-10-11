# -*- coding: utf-8 -*-
"""
SubmissionAuthorizationGate + AuthorizationDecision（AT51-55）。

对齐 Phase 6 AT51-55：Human Authorization Boundary。不实现真实 bounty submission。

职责：
  - AuthorizationDecision（frozen）：人类授权裁决（authorized / authorized_by / authorized_at /
    reason / status）。
  - SubmissionAuthorizationGate.authorize(submission_package_ref, human_authorization_record)：
    将 SubmissionPackageRef 与 human authorization record 装配为 AuthorizationDecision。

授权规则（Fail-Closed）：
  A. submission_package_ref 缺失 -> BLOCK。
  B. human_authorization_record 缺失 -> BLOCK。
  C. 授权状态非 APPROVED -> BLOCK。
  D. 禁止自动生成授权（仅 APPROVED 通过；非 APPROVED 一律 BLOCK）。
  E. 禁止读取 configs/local/authorized_canary.json（本模块不触文件系统）。

关键约束（不实现真实提交）：
  - 仅建立 AuthorizationDecision（「授权是否成立」的裁决），不调用任何外部 bounty 平台。
  - authorized_by / authorized_at 仅透传 human_authorization_record 的字段，不伪造。

禁止：
  - 读取 configs/local/authorized_canary.json（不 import os/json/Path；不打开任何文件）。
  - 调用外部提交平台（不 import requests/httpx/socket/urllib；无 submit 网络调用）。
  - 自动生成授权（非 APPROVED -> BLOCK）。
  - 修改 submission_package_ref / human_authorization_record（只读 pulling 字段）。

依赖方向：本模块不 import canary_runtime_boundary / canary_controller / reporting（避免循环依赖）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# 授权状态（human authorization record 的 verdict）。
APPROVED = "APPROVED"

# 授权裁决状态。
AUTHORIZATION_ALLOWED = "ALLOW"
AUTHORIZATION_BLOCKED = "BLOCK"

# Fail-Closed 原因。
_MISSING_SUBMISSION_REASON = "missing submission package ref"
_MISSING_AUTHORIZATION_REASON = "missing human authorization record"
_NOT_APPROVED_REASON = "authorization not approved"


@dataclass(frozen=True)
class AuthorizationDecision:
    """AuthorizationDecision（frozen）：人类授权裁决。

    authorized: bool — 是否授权。
    authorized_by / authorized_at — 授权人 / 授权时间（透传 human record）。
    reason — 裁决原因。
    status: str — "ALLOW" | "BLOCK"。
    """

    authorized: bool
    authorized_by: str
    authorized_at: str
    reason: str = ""
    status: str = ""  # "ALLOW" | "BLOCK"


class SubmissionAuthorizationGate:
    """SubmissionAuthorizationGate：SubmissionPackageRef + human authorization -> AuthorizationDecision。"""

    __slots__ = ()

    def authorize(
        self,
        submission_package_ref: Any,
        human_authorization_record: Any,
    ) -> AuthorizationDecision:
        """装配 SubmissionPackageRef + human authorization record -> AuthorizationDecision。

        Fail-Closed（A/B/C/D）：
          - submission_package_ref 缺失 -> BLOCK。
          - human_authorization_record 缺失 -> BLOCK。
          - 授权状态非 APPROVED -> BLOCK。
        """
        if submission_package_ref is None:
            return self._block(_MISSING_SUBMISSION_REASON)
        if human_authorization_record is None:
            return self._block(_MISSING_AUTHORIZATION_REASON)
        # C/D: 授权状态非 APPROVED -> BLOCK（禁止自动生成授权）。
        if getattr(human_authorization_record, "status", "") != APPROVED:
            return self._block(
                f"{_NOT_APPROVED_REASON}: {getattr(human_authorization_record, 'status', '')}"
            )
        # 仅 APPROVED 通过：authorized_by / authorized_at 仅透传，不伪造。
        return AuthorizationDecision(
            authorized=True,
            authorized_by=str(getattr(human_authorization_record, "authorized_by", "")),
            authorized_at=str(getattr(human_authorization_record, "authorized_at", "")),
            reason="human authorization approved",
            status=AUTHORIZATION_ALLOWED,
        )

    # ------------------------------------------------------------------
    # 内部辅助（Fail-Closed）
    # ------------------------------------------------------------------
    @staticmethod
    def _block(reason: str) -> AuthorizationDecision:
        """Fail-Closed：构造一个 BLOCK 授权裁决。"""
        return AuthorizationDecision(
            authorized=False,
            authorized_by="",
            authorized_at="",
            reason=reason,
            status=AUTHORIZATION_BLOCKED,
        )

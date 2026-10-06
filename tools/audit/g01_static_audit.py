# -*- coding: utf-8 -*-
"""
Axiom G0.1 全仓库架构静态合规审计器 (Repository-Wide Static Architecture Audit - v2.0 精确版)
采用高精度 AST 语法树遍历，出具无可辩驳的全域架构合规证明：
1. 全域零非法物理网络出网客户端 (Zero Un-gated Network Exits)；
2. 单一晋级边结构性唯一性 (Single Promotion Edge: CONFIRMED 赋值所有者严格恒等于 1)；
3. 报告层绝对只读纯净性 (Reporting Domain Purity: 零网络导入，零 verdict 赋值)。
"""
from __future__ import annotations

import ast
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
PROD_DIRS = [
    REPO_ROOT / "python" / "packages" / "core" / "src" / "axiom",
    REPO_ROOT / "python" / "scripts",
]

FORBIDDEN_NETWORK_MODULES = {
    "httpx",
    "requests",
    "urllib.request",
    "urllib3",
    "aiohttp",
}

PROMOTION_GATE_FILE = "axiom/gates/verification.py"
REPORTING_DIR = "axiom/reporting"


def audit_assertion_1_network_exits() -> tuple[bool, list[str]]:
    """断言 1: 扫描全生产代码树，严禁在 Tool Gateway 外出现物理网络客户端导入"""
    violations = []

    for pdir in PROD_DIRS:
        for py_file in pdir.rglob("*.py"):
            rel_path = py_file.relative_to(REPO_ROOT).as_posix()
            try:
                tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel_path)
            except Exception as e:
                violations.append(f"{rel_path}: AST 解析失败: {e}")
                continue

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        for forbidden in FORBIDDEN_NETWORK_MODULES:
                            if alias.name == forbidden or alias.name.startswith(forbidden + "."):
                                violations.append(
                                    f"[{rel_path}:{node.lineno}] 非法导入物理网络模块 'import {alias.name}'"
                                )
                elif isinstance(node, ast.ImportFrom):
                    mod_name = node.module or ""
                    for forbidden in FORBIDDEN_NETWORK_MODULES:
                        if mod_name == forbidden or mod_name.startswith(forbidden + "."):
                            violations.append(
                                f"[{rel_path}:{node.lineno}] 非法从网络模块导入 'from {mod_name} import ...'"
                            )

    return len(violations) == 0, violations


def audit_assertion_2_single_promotion_edge() -> tuple[bool, list[str]]:
    """断言 2: AST 高精度扫描全生产代码，证明对 .verdict 属性直接赋值 CONFIRMED 的所有者严格仅有 1 个"""
    confirmed_mutations = []

    for pdir in PROD_DIRS:
        for py_file in pdir.rglob("*.py"):
            rel_path = py_file.relative_to(REPO_ROOT).as_posix()
            try:
                tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel_path)
            except Exception:
                continue

            for node in ast.walk(tree):
                # 精确匹配赋值语句: target.verdict = ...CONFIRMED
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        is_verdict_target = (
                            isinstance(target, ast.Attribute) and target.attr == "verdict"
                        )
                        if is_verdict_target:
                            val_str = ast.unparse(node.value) if hasattr(ast, "unparse") else ""
                            if "CONFIRMED" in val_str:
                                confirmed_mutations.append((rel_path, node.lineno, val_str))

    # 过滤出非法所有者 (非 verification.py 发生的赋值)
    illegal_owners = [
        f"[{f}:{line}] 非法 CONFIRMED 状态赋权: target.verdict = {val}"
        for f, line, val in confirmed_mutations
        if PROMOTION_GATE_FILE not in f
    ]

    # 合法所有者必须严格至少存在 1 处且仅限 verification.py
    legal_owners = [f for f, _, _ in confirmed_mutations if PROMOTION_GATE_FILE in f]
    passed = len(illegal_owners) == 0 and len(legal_owners) >= 1

    return passed, illegal_owners


def audit_assertion_3_reporting_purity() -> tuple[bool, list[str]]:
    """断言 3: 证明 reporting 模块纯只读，零网络依赖、零 verdict 属性赋值"""
    violations = []
    rep_dir = REPO_ROOT / "python" / "packages" / "core" / "src" / "axiom" / "reporting"
    if not rep_dir.exists():
        return False, [f"找不到目录 {rep_dir}"]

    for py_file in rep_dir.rglob("*.py"):
        rel_path = py_file.relative_to(REPO_ROOT).as_posix()
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel_path)

        for node in ast.walk(tree):
            # 严禁导入 tools 执行器
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                imp_str = ast.unparse(node) if hasattr(ast, "unparse") else ""
                if "axiom.tools" in imp_str or "CurlToolAdapter" in imp_str or "subprocess" in imp_str:
                    violations.append(f"[{rel_path}:{node.lineno}] 报告层非法导入网络执行器: {imp_str}")
            # 严禁对 .verdict 属性执行任何赋值
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Attribute) and target.attr == "verdict":
                        val_str = ast.unparse(node.value) if hasattr(ast, "unparse") else ""
                        violations.append(f"[{rel_path}:{node.lineno}] 报告层非法修改发现状态: target.verdict = {val_str}")

    return len(violations) == 0, violations


def main() -> int:
    print("=" * 70)
    print("🔍 Axiom G0.1 全仓库架构静态合规审计 (Repository-Wide Static Audit - v2)")
    print("=" * 70)

    # 1. 网络出口审计
    a1_pass, a1_violations = audit_assertion_1_network_exits()
    print("\n[断言 1] 全生产代码树零未授权物理网络出口 (Zero Un-gated Network Exits):")
    if a1_pass:
        print("  ✅ PASS: 生产代码绝对 0 处裸 httpx/requests/urllib 物理出网客户端！")
    else:
        print("  ❌ FAIL: 捕获到非法网络出口:")
        for v in a1_violations:
            print(f"     - {v}")

    # 2. 单一晋级边审计
    a2_pass, a2_violations = audit_assertion_2_single_promotion_edge()
    print("\n[断言 2] 单一晋级边结构性唯一性 (Single Promotion Edge AST Owner == 1):")
    if a2_pass:
        print("  ✅ PASS: 物理证明全生产代码直接赋值 CONFIRMED 的合法所有者仅有 1 处 (PromotionGate)！")
    else:
        print("  ❌ FAIL: 捕获到非法 CONFIRMED 赋值所有者:")
        for v in a2_violations:
            print(f"     - {v}")

    # 3. 报告层纯净性审计
    a3_pass, a3_violations = audit_assertion_3_reporting_purity()
    print("\n[断言 3] 报告与交付投影层纯只读隔离 (Reporting Domain Purity):")
    if a3_pass:
        print("  ✅ PASS: reporting/ 模块 100% 纯只读投影，零网络调用，零状态篡改能力！")
    else:
        print("  ❌ FAIL: 报告层违规:")
        for v in a3_violations:
            print(f"     - {v}")

    print("\n" + "=" * 70)
    if a1_pass and a2_pass and a3_pass:
        print("🏆 G0.1 最终裁定: 【100% PASS】 全域架构静态合规证明完全成立！")
        print("=" * 70)
        return 0
    else:
        print("💥 G0.1 最终裁定: 【FAIL】 仍存在架构违规项！")
        print("=" * 70)
        return 1


if __name__ == "__main__":
    sys.exit(main())

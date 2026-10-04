#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Axiom AST Worker 命令行执行器：供 Rust crates/core 跨语言调用
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "python" / "packages" / "core" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from axiom.recon.ast_worker import run_ast_worker

if __name__ == "__main__":
    raise SystemExit(run_ast_worker())

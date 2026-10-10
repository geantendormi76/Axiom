# -*- coding: utf-8 -*-
"""
Unit tests for the shared Aimy reference-source resolution helper
(``tests/aimy_ref_loader.py``).

These tests verify that the single canonical configuration item
``AIMY_REFERENCE_ROOT`` drives source location, that the legacy ``AIMY_REF_PATH``
alias and the ``/tmp/aimy-ext`` default remain backward compatible, and that a
missing source yields a clear, actionable error.

OFFLINE: no network / DNS / subprocess / real-Aimy import.
"""
from __future__ import annotations

import pytest

import aimy_ref_loader


def test_resolve_prefers_canonical_env(monkeypatch):
    monkeypatch.setenv("AIMY_REFERENCE_ROOT", "/opt/aimy-ref")
    monkeypatch.delenv("AIMY_REF_PATH", raising=False)
    assert aimy_ref_loader.resolve_aimy_root() == "/opt/aimy-ref"


def test_resolve_falls_back_to_legacy_alias(monkeypatch):
    monkeypatch.delenv("AIMY_REFERENCE_ROOT", raising=False)
    monkeypatch.setenv("AIMY_REF_PATH", "/opt/aimy-legacy")
    assert aimy_ref_loader.resolve_aimy_root() == "/opt/aimy-legacy"


def test_resolve_falls_back_to_legacy_default(monkeypatch):
    monkeypatch.delenv("AIMY_REFERENCE_ROOT", raising=False)
    monkeypatch.delenv("AIMY_REF_PATH", raising=False)
    assert aimy_ref_loader.resolve_aimy_root() == "/tmp/aimy-ext"


def test_aimy_source_path_joins_root(monkeypatch):
    monkeypatch.setenv("AIMY_REFERENCE_ROOT", "/opt/aimy-ref")
    assert aimy_ref_loader.aimy_source_path("tools/sqli_oob.py") == (
        "/opt/aimy-ref/tools/sqli_oob.py"
    )


def test_require_missing_source_raises_actionable_error(monkeypatch, tmp_path):
    # Point the root at an empty temp dir so the file provably does not exist.
    monkeypatch.setenv("AIMY_REFERENCE_ROOT", str(tmp_path))
    with pytest.raises(FileNotFoundError) as excinfo:
        aimy_ref_loader.require_aimy_source("tools/sqli_oob.py")
    message = str(excinfo.value)
    assert "AIMY_REFERENCE_ROOT" in message
    assert "tools/sqli_oob.py" in message


def test_require_existing_source_returns_path(monkeypatch, tmp_path):
    src = tmp_path / "tools" / "sqli_oob.py"
    src.parent.mkdir()
    src.write_text("# snapshot\n")
    monkeypatch.setenv("AIMY_REFERENCE_ROOT", str(tmp_path))
    assert aimy_ref_loader.require_aimy_source("tools/sqli_oob.py") == str(src)

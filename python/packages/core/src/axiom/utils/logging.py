# -*- coding: utf-8 -*-
"""
Axiom logging boundary (minimal).

Thin wrapper around the stdlib ``logging`` module, mirroring the semantics of
Aimy's ``tools.log_utils.get_logger`` used by migrated research-logic modules
(e.g. ``axiom.oracle.semantic_diff``). Provides only what the batch needs: a
``get_logger(name)`` returning a stdlib ``logging.Logger``.
"""
import logging


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)

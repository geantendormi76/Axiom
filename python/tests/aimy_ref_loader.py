# -*- coding: utf-8 -*-
"""
Shared helper for locating the pinned Aimy reference source during A4
differential / parity / migration tests.

Every A4 test that loads the pre-migration Aimy reference must resolve the same
Aimy source ROOT through a single, explicit configuration item so the locked
checkout is never hard-coded into an individual test.

Resolution order for the Aimy reference source ROOT (first match wins):
  1. ``AIMY_REFERENCE_ROOT``  -- canonical, preferred configuration item.
  2. ``AIMY_REF_PATH``        -- legacy alias (backward compatible).
  3. ``/tmp/aimy-ext``        -- legacy default (backward compatible).

A single source file is resolved by joining the resolved ROOT with a relative
path (e.g. ``tools/sqli_oob.py``). When the file cannot be located a clear,
actionable error is raised so the operator can point ``AIMY_REFERENCE_ROOT`` at
the locked Aimy checkout.

OFFLINE: this module performs no network / DNS / subprocess / real-Aimy work.
It only inspects the environment and the local filesystem.
"""
from __future__ import annotations

import os

# Legacy default ROOT, kept for backward compatibility.
LEGACY_AIMY_ROOT = "/tmp/aimy-ext"


def resolve_aimy_root() -> str:
    """Resolve the Aimy reference source ROOT.

    Honors ``AIMY_REFERENCE_ROOT`` (canonical), then ``AIMY_REF_PATH``
    (legacy alias), then the legacy ``/tmp/aimy-ext`` default.
    """
    return (
        os.environ.get("AIMY_REFERENCE_ROOT")
        or os.environ.get("AIMY_REF_PATH")
        or LEGACY_AIMY_ROOT
    )


def aimy_source_path(relpath: str) -> str:
    """Absolute path to an Aimy source file under the resolved ROOT."""
    return os.path.join(resolve_aimy_root(), relpath)


def require_aimy_source(relpath: str) -> str:
    """Return the absolute path to an Aimy source file.

    ``relpath`` is relative to the Aimy reference source ROOT, e.g.
    ``"tools/sqli_oob.py"``. Raises a clear, actionable :class:`FileNotFoundError`
    when the file cannot be located under the resolved ROOT.
    """
    path = aimy_source_path(relpath)
    if not os.path.isfile(path):
        raise FileNotFoundError(
            "Aimy reference source not found: %s\n"
            "  Resolved Aimy ROOT: %s\n"
            "  Set the environment variable AIMY_REFERENCE_ROOT to the locked "
            "Aimy checkout root (e.g. /home/zhz/sources/aimy-skill) so that "
            "%s can be resolved." % (path, resolve_aimy_root(), relpath)
        )
    return path

# -*- coding: utf-8 -*-
"""Axiom 指纹识别能力模块 (Reconnaissance Fingerprints)"""
from axiom.recon.fingerprints.version_fingerprint import VersionFingerprint, VersionInfo, fingerprint_target
from axiom.recon.fingerprints.cms_fingerprint import fingerprint, check_batch

__all__ = [
    "VersionFingerprint",
    "VersionInfo",
    "fingerprint_target",
    "fingerprint",
    "check_batch",
]

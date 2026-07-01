"""
ReconX - Security Headers Audit Module
"""
from __future__ import annotations
from typing import Dict
from core.config import SECURITY_HEADERS
from core.engine import SubdomainResult
from core.logger import get_logger

logger = get_logger("headers")


def audit_host(result: SubdomainResult) -> None:
    headers = {k.lower(): v for k, v in result.headers.items()}
    score = 0
    report = {}
    for hdr, meta in SECURITY_HEADERS.items():
        present = hdr.lower() in headers
        report[hdr] = present
        if present:
            score += meta["weight"]
    result.security_headers = report
    result.security_score = score


def audit_all(subdomains: Dict[str, SubdomainResult]) -> None:
    for result in subdomains.values():
        audit_host(result)
    logger.info("Security header audit complete")

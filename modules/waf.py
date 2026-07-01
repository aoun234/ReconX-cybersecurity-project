"""
ReconX - WAF Detection Module
"""
from __future__ import annotations
from typing import Dict
from core.config import WAF_SIGNATURES
from core.engine import SubdomainResult
from core.logger import get_logger

logger = get_logger("waf")


def detect_host(result: SubdomainResult) -> None:
    headers = {k.lower(): v.lower() for k, v in result.headers.items()}
    body = (getattr(result, "_body", "") or "").lower()
    for waf, sigs in WAF_SIGNATURES.items():
        matched = False
        for hdr, val in sigs.get("headers", {}).items():
            if hdr.lower() in headers:
                if not val or val.lower() in headers[hdr.lower()]:
                    matched = True; break
        if not matched:
            for pattern in sigs.get("body", []):
                if pattern.lower() in body:
                    matched = True; break
        if matched:
            result.waf = waf; return


def detect_all(subdomains: Dict[str, SubdomainResult]) -> None:
    for result in subdomains.values():
        detect_host(result)
    logger.info("WAF detection complete")

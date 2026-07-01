"""
ReconX - CDN Detection Module
"""
from __future__ import annotations
from typing import Dict
from core.config import CDN_SIGNATURES
from core.engine import SubdomainResult
from core.logger import get_logger

logger = get_logger("cdn")


def detect_host(result: SubdomainResult) -> None:
    headers = {k.lower(): v.lower() for k, v in result.headers.items()}
    cname = (result.cname or "").lower()
    for cdn, sigs in CDN_SIGNATURES.items():
        for hdr in sigs.get("headers", []):
            if hdr.lower() in headers:
                result.cdn = cdn; return
        for pattern in sigs.get("cname", []):
            if pattern in cname:
                result.cdn = cdn; return


def detect_all(subdomains: Dict[str, SubdomainResult]) -> None:
    for result in subdomains.values():
        detect_host(result)
    logger.info("CDN detection complete")

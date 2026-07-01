"""
ReconX - Technology Detection Module
"""
from __future__ import annotations
from typing import Dict
from core.config import TECH_SIGNATURES
from core.engine import SubdomainResult
from core.logger import get_logger

logger = get_logger("tech")


def detect_host(result: SubdomainResult) -> None:
    body = getattr(result, "_body", "") or ""
    headers = {k.lower(): v.lower() for k, v in result.headers.items()}
    for tech, sigs in TECH_SIGNATURES.items():
        matched = False
        for pattern in sigs.get("html", []):
            if pattern.lower() in body.lower():
                matched = True; break
        if not matched:
            for hdr, val in sigs.get("headers", {}).items():
                hv = headers.get(hdr.lower(), "")
                if val is None or val.lower() in hv:
                    matched = True; break
        if not matched:
            cookies_str = headers.get("set-cookie", "")
            for cookie in sigs.get("cookies", []):
                if cookie.lower() in cookies_str:
                    matched = True; break
        if matched and tech not in result.technologies:
            result.technologies.append(tech)


def detect_all(subdomains: Dict[str, SubdomainResult]) -> None:
    for result in subdomains.values():
        detect_host(result)
    logger.info("Technology detection complete")

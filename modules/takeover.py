"""
ReconX - Subdomain Takeover Detection
"""
from __future__ import annotations
import asyncio
from typing import Dict
import aiohttp
from core.config import TAKEOVER_FINGERPRINTS, ScanConfig
from core.engine import SubdomainResult
from core.logger import get_logger

logger = get_logger("takeover")


async def check_host(sub: str, result: SubdomainResult, session: aiohttp.ClientSession, config: ScanConfig) -> None:
    # Only check if NOT live (possible dangling DNS)
    if result.is_live and result.http_status and result.http_status < 400:
        return
    for url in [f"https://{sub}", f"http://{sub}"]:
        try:
            async with session.get(url, ssl=False, timeout=aiohttp.ClientTimeout(total=8)) as resp:
                body = await resp.text(errors="replace")
                for service, patterns in TAKEOVER_FINGERPRINTS.items():
                    for pattern in patterns:
                        if pattern.lower() in body.lower():
                            result.takeover_vulnerable = True
                            result.takeover_service = service
                            logger.warning(f"Takeover vuln: {sub} -> {service}")
                            return
        except Exception:
            pass


async def check_all(subdomains: Dict[str, SubdomainResult], session: aiohttp.ClientSession, config: ScanConfig) -> None:
    sem = asyncio.Semaphore(config.threads)
    async def _safe(sub, result):
        async with sem:
            await check_host(sub, result, session, config)
    await asyncio.gather(*[_safe(s, r) for s, r in subdomains.items()], return_exceptions=True)
    vulns = sum(1 for r in subdomains.values() if r.takeover_vulnerable)
    logger.info(f"Takeover check complete: {vulns} vulnerable")

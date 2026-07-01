"""
ReconX - ASN Intelligence Module
"""
from __future__ import annotations
import asyncio
from typing import Dict
import aiohttp
from core.config import ScanConfig
from core.engine import SubdomainResult
from core.logger import get_logger

logger = get_logger("asn")


async def lookup_ip(ip: str, session: aiohttp.ClientSession) -> dict:
    try:
        async with session.get(f"https://ipapi.co/{ip}/json/", ssl=False) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                return {
                    "asn": data.get("asn", ""),
                    "org": data.get("org", ""),
                    "country": data.get("country_name", ""),
                    "city": data.get("city", ""),
                    "isp": data.get("org", ""),
                }
    except Exception:
        pass
    return {}


async def lookup_all(subdomains: Dict[str, SubdomainResult], session: aiohttp.ClientSession, config: ScanConfig) -> None:
    sem = asyncio.Semaphore(10)
    seen_ips = {}
    async def _safe(result):
        async with sem:
            if not result.ip_addresses:
                return
            ip = result.ip_addresses[0]
            if ip not in seen_ips:
                seen_ips[ip] = await lookup_ip(ip, session)
            result.asn_data = seen_ips[ip]
    await asyncio.gather(*[_safe(r) for r in subdomains.values()], return_exceptions=True)
    logger.info("ASN lookups complete")

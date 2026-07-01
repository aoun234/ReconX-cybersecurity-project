"""
ReconX - WHOIS Lookup Module
"""
from __future__ import annotations
import asyncio
from typing import Dict
import whois
import tldextract
from core.config import ScanConfig
from core.engine import SubdomainResult
from core.logger import get_logger

logger = get_logger("whois")


async def lookup_domain(result: SubdomainResult, config: ScanConfig) -> None:
    loop = asyncio.get_event_loop()
    def _query():
        try:
            ext = tldextract.extract(result.subdomain)
            domain = f"{ext.domain}.{ext.suffix}"
            w = whois.whois(domain)
            return {
                "domain": domain,
                "registrar": str(w.registrar or ""),
                "creation_date": str(w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date or ""),
                "expiration_date": str(w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date or ""),
                "name_servers": w.name_servers or [],
                "status": w.status or [],
                "org": str(w.org or ""),
                "country": str(w.country or ""),
            }
        except Exception:
            return None
    result.whois_data = await loop.run_in_executor(None, _query)


async def lookup_all(subdomains: Dict[str, SubdomainResult], config: ScanConfig) -> None:
    seen_domains = set()
    tasks = []
    sem = asyncio.Semaphore(5)
    async def _safe(result):
        async with sem:
            ext = tldextract.extract(result.subdomain)
            domain = f"{ext.domain}.{ext.suffix}"
            if domain in seen_domains:
                return
            seen_domains.add(domain)
            await lookup_domain(result, config)
    await asyncio.gather(*[_safe(r) for r in subdomains.values()], return_exceptions=True)
    logger.info("WHOIS lookups complete")

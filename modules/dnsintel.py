"""
ReconX - DNS Intelligence Module
"""
from __future__ import annotations
import asyncio
from typing import Dict, Any
import dns.asyncresolver
import dns.exception
from core.config import ScanConfig
from core.engine import SubdomainResult
from core.logger import get_logger

logger = get_logger("dns")

RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA"]


async def resolve_host(result: SubdomainResult, config: ScanConfig) -> None:
    resolver = dns.asyncresolver.Resolver()
    resolver.nameservers = config.resolvers
    resolver.timeout = 5
    resolver.lifetime = 8

    for rtype in RECORD_TYPES:
        try:
            answers = await resolver.resolve(result.subdomain, rtype)
            records = []
            for rdata in answers:
                records.append(str(rdata))
            result.dns_records[rtype] = records
            if rtype == "A":
                result.ip_addresses = records
            elif rtype == "CNAME":
                result.cname = records[0] if records else None
        except (dns.exception.DNSException, Exception):
            pass


async def resolve_all(subdomains: Dict[str, SubdomainResult], config: ScanConfig) -> None:
    sem = asyncio.Semaphore(config.threads)
    async def _safe(result):
        async with sem:
            await resolve_host(result, config)
    await asyncio.gather(*[_safe(r) for r in subdomains.values()], return_exceptions=True)
    logger.info(f"DNS resolution complete for {len(subdomains)} subdomains")

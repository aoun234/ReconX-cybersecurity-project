"""
ReconX - Passive Subdomain Enumeration
Sources: crt.sh, AlienVault OTX, RapidDNS, URLScan, Anubis, ThreatCrowd
"""
from __future__ import annotations
import asyncio
import re
from typing import List, Set, Tuple
import aiohttp
import tldextract
from core.logger import get_logger

logger = get_logger("subdomains")
SUB_RE = re.compile(r"(?:[a-zA-Z0-9\*](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}")


def _clean(domain: str, target: str) -> Set[str]:
    found = set()
    for m in SUB_RE.findall(domain):
        m = m.strip().lower().lstrip("*.")
        if m.endswith(f".{target}") or m == target:
            found.add(m)
    return found


async def _crtsh(target: str, session: aiohttp.ClientSession) -> Set[Tuple[str, str]]:
    results = set()
    try:
        async with session.get(
            f"https://crt.sh/?q=%.{target}&output=json", ssl=False
        ) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                for entry in data:
                    for name in entry.get("name_value", "").splitlines():
                        for sub in _clean(name, target):
                            results.add((sub, "crtsh"))
    except Exception as e:
        logger.debug(f"crt.sh error: {e}")
    return results


async def _alienvault(target: str, session: aiohttp.ClientSession) -> Set[Tuple[str, str]]:
    results = set()
    try:
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{target}/passive_dns"
        async with session.get(url, ssl=False) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                for entry in data.get("passive_dns", []):
                    for sub in _clean(entry.get("hostname", ""), target):
                        results.add((sub, "alienvault"))
    except Exception as e:
        logger.debug(f"AlienVault error: {e}")
    return results


async def _rapiddns(target: str, session: aiohttp.ClientSession) -> Set[Tuple[str, str]]:
    results = set()
    try:
        async with session.get(
            f"https://rapiddns.io/subdomain/{target}?full=1", ssl=False
        ) as resp:
            if resp.status == 200:
                text = await resp.text()
                for sub in _clean(text, target):
                    results.add((sub, "rapiddns"))
    except Exception as e:
        logger.debug(f"RapidDNS error: {e}")
    return results


async def _urlscan(target: str, session: aiohttp.ClientSession) -> Set[Tuple[str, str]]:
    results = set()
    try:
        async with session.get(
            f"https://urlscan.io/api/v1/search/?q=domain:{target}&size=200", ssl=False
        ) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                for result in data.get("results", []):
                    page = result.get("page", {})
                    for sub in _clean(page.get("domain", ""), target):
                        results.add((sub, "urlscan"))
    except Exception as e:
        logger.debug(f"URLScan error: {e}")
    return results


async def _anubis(target: str, session: aiohttp.ClientSession) -> Set[Tuple[str, str]]:
    results = set()
    try:
        async with session.get(
            f"https://jldc.me/anubis/subdomains/{target}", ssl=False
        ) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                for sub in data if isinstance(data, list) else []:
                    for s in _clean(sub, target):
                        results.add((s, "anubis"))
    except Exception as e:
        logger.debug(f"Anubis error: {e}")
    return results


async def _threatcrowd(target: str, session: aiohttp.ClientSession) -> Set[Tuple[str, str]]:
    results = set()
    try:
        async with session.get(
            f"https://www.threatcrowd.org/searchApi/v2/domain/report/?domain={target}", ssl=False
        ) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                for sub in data.get("subdomains", []):
                    for s in _clean(sub, target):
                        results.add((s, "threatcrowd"))
    except Exception as e:
        logger.debug(f"ThreatCrowd error: {e}")
    return results


SOURCE_MAP = {
    "crtsh": _crtsh,
    "alienvault": _alienvault,
    "rapiddns": _rapiddns,
    "urlscan": _urlscan,
    "anubis": _anubis,
    "threatcrowd": _threatcrowd,
}


async def enumerate(
    target: str,
    sources: List[str],
    session: aiohttp.ClientSession,
) -> Set[Tuple[str, str]]:
    """Enumerate subdomains from all enabled sources."""
    ext = tldextract.extract(target)
    domain = f"{ext.domain}.{ext.suffix}"
    tasks = [
        SOURCE_MAP[src](domain, session)
        for src in sources
        if src in SOURCE_MAP
    ]
    results: Set[Tuple[str, str]] = set()
    gathered = await asyncio.gather(*tasks, return_exceptions=True)
    for item in gathered:
        if isinstance(item, set):
            results.update(item)
    # Always include the target itself
    results.add((domain, "target"))
    logger.info(f"Enumeration complete: {len(results)} subdomain-source pairs")
    return results

"""
ReconX - Favicon Hashing (MurmurHash3)
"""
from __future__ import annotations
import asyncio
import base64
import re
from typing import Dict
import aiohttp
import mmh3
from bs4 import BeautifulSoup
from core.config import ScanConfig
from core.engine import SubdomainResult
from core.logger import get_logger

logger = get_logger("favicon")


async def hash_host(sub: str, result: SubdomainResult, session: aiohttp.ClientSession, config: ScanConfig) -> None:
    base = result.final_url or f"https://{sub}"
    body = getattr(result, "_body", "") or ""
    favicon_url = base.rstrip("/") + "/favicon.ico"

    # Try to find favicon link in HTML
    soup = BeautifulSoup(body, "html.parser")
    for link in soup.find_all("link", rel=re.compile(r"icon", re.I)):
        href = link.get("href", "")
        if href:
            if href.startswith("//"):
                favicon_url = "https:" + href
            elif href.startswith("http"):
                favicon_url = href
            elif href.startswith("/"):
                favicon_url = base.rstrip("/") + href
            break

    try:
        async with session.get(favicon_url, ssl=False, timeout=aiohttp.ClientTimeout(total=8)) as resp:
            if resp.status == 200:
                data = await resp.read()
                b64 = base64.encodebytes(data).decode()
                result.favicon_hash = str(mmh3.hash(b64))
    except Exception:
        pass


async def hash_all(subdomains: Dict[str, SubdomainResult], session: aiohttp.ClientSession, config: ScanConfig) -> None:
    sem = asyncio.Semaphore(20)
    async def _safe(sub, result):
        async with sem:
            await hash_host(sub, result, session, config)
    await asyncio.gather(*[_safe(s, r) for s, r in subdomains.items()], return_exceptions=True)
    logger.info("Favicon hashing complete")

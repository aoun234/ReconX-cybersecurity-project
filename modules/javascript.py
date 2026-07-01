"""
ReconX - JavaScript Endpoint Extractor
"""
from __future__ import annotations
import asyncio
import re
from typing import Dict, List, Set
import aiohttp
from bs4 import BeautifulSoup
from core.config import ScanConfig
from core.engine import SubdomainResult
from core.logger import get_logger

logger = get_logger("javascript")

ENDPOINT_RE = re.compile(
    r"""["'`]((?:https?://[^"'`\s]+|(?:/[a-zA-Z0-9_\-./]+)+(?:\?[^"'`\s]*)?))["`']""",
    re.MULTILINE,
)


async def extract_host(sub: str, result: SubdomainResult, session: aiohttp.ClientSession, config: ScanConfig) -> None:
    base = result.final_url or f"https://{sub}"
    body = getattr(result, "_body", "") or ""
    endpoints: Set[str] = set()

    # Extract from inline/embedded HTML
    for m in ENDPOINT_RE.findall(body):
        if len(m) > 3:
            endpoints.add(m)

    # Find external JS files and fetch them
    soup = BeautifulSoup(body, "html.parser")
    js_urls = []
    for tag in soup.find_all("script", src=True):
        src = tag["src"]
        if src.startswith("//"):
            src = "https:" + src
        elif src.startswith("/"):
            src = base.rstrip("/") + src
        elif not src.startswith("http"):
            src = base.rstrip("/") + "/" + src
        js_urls.append(src)

    sem = asyncio.Semaphore(5)
    async def fetch_js(url):
        async with sem:
            try:
                async with session.get(url, ssl=False, timeout=aiohttp.ClientTimeout(total=8)) as resp:
                    js_body = await resp.text(errors="replace")
                    for ep in ENDPOINT_RE.findall(js_body):
                        if len(ep) > 3:
                            endpoints.add(ep)
            except Exception:
                pass

    if js_urls:
        await asyncio.gather(*[fetch_js(u) for u in js_urls[:10]], return_exceptions=True)

    result.js_endpoints = sorted(endpoints)[:100]


async def extract_all(subdomains: Dict[str, SubdomainResult], session: aiohttp.ClientSession, config: ScanConfig) -> None:
    sem = asyncio.Semaphore(20)
    async def _safe(sub, result):
        async with sem:
            await extract_host(sub, result, session, config)
    await asyncio.gather(*[_safe(s, r) for s, r in subdomains.items()], return_exceptions=True)
    logger.info("JS endpoint extraction complete")

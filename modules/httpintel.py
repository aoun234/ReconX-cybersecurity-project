"""
ReconX - HTTP Intelligence & Live Host Detection
"""
from __future__ import annotations
import asyncio
import re
from typing import Dict, Optional
import aiohttp
from core.config import ScanConfig
from core.engine import SubdomainResult
from core.logger import get_logger

logger = get_logger("http")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


async def probe_host(sub: str, result: SubdomainResult, session: aiohttp.ClientSession, config: ScanConfig) -> None:
    for scheme in ["https", "http"]:
        url = f"{scheme}://{sub}"
        try:
            start = asyncio.get_event_loop().time()
            async with session.get(url, allow_redirects=True, ssl=False, timeout=aiohttp.ClientTimeout(total=config.timeout)) as resp:
                elapsed = asyncio.get_event_loop().time() - start
                status = resp.status
                if scheme == "https":
                    result.https_status = status
                else:
                    result.http_status = status
                if status < 500:
                    result.is_live = True
                    result.response_time = round(elapsed, 3)
                    result.final_url = str(resp.url)
                    result.server = resp.headers.get("Server", "")
                    result.headers = dict(resp.headers)
                    try:
                        body = await resp.text(errors="replace")
                        m = TITLE_RE.search(body)
                        if m:
                            result.title = m.group(1).strip()[:200]
                        result._body = body[:50000]
                    except Exception:
                        result._body = ""
                    if not hasattr(result, '_scheme'):
                        result._scheme = scheme
                    break
        except Exception:
            pass


async def probe_all(subdomains: Dict[str, SubdomainResult], session: aiohttp.ClientSession, config: ScanConfig) -> None:
    sem = asyncio.Semaphore(config.threads)
    async def _safe(sub, result):
        async with sem:
            await probe_host(sub, result, session, config)
    await asyncio.gather(*[_safe(s, r) for s, r in subdomains.items()], return_exceptions=True)
    live = sum(1 for r in subdomains.values() if r.is_live)
    logger.info(f"HTTP probe complete: {live}/{len(subdomains)} live")

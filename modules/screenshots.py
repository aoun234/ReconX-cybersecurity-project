"""
ReconX - Website Screenshots using Playwright
"""
from __future__ import annotations
import asyncio
from pathlib import Path
from typing import Dict
from core.config import ScanConfig, SCREENSHOTS_DIR
from core.engine import SubdomainResult
from core.logger import get_logger

logger = get_logger("screenshots")


async def capture_all(subdomains: Dict[str, SubdomainResult], config: ScanConfig) -> None:
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        logger.warning("Playwright not installed. Run: pip install playwright && playwright install chromium")
        return

    live = {s: r for s, r in subdomains.items() if r.is_live}
    if not live:
        return

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        sem = asyncio.Semaphore(3)

        async def capture(sub: str, result: SubdomainResult):
            async with sem:
                url = result.final_url or f"https://{sub}"
                path = SCREENSHOTS_DIR / f"{sub.replace('.', '_')}.png"
                try:
                    context = await browser.new_context(
                        viewport={"width": config.screenshot_width, "height": config.screenshot_height},
                        user_agent=config.user_agent,
                        ignore_https_errors=True,
                    )
                    page = await context.new_page()
                    await page.goto(url, timeout=20000, wait_until="domcontentloaded")
                    await page.screenshot(path=str(path), full_page=False)
                    result.screenshot_path = str(path)
                    await context.close()
                except Exception as e:
                    logger.debug(f"Screenshot failed for {sub}: {e}")

        await asyncio.gather(*[capture(s, r) for s, r in live.items()], return_exceptions=True)
        await browser.close()
    logger.info(f"Screenshots captured for {len(live)} hosts")

"""
ReconX - Main Scanner Orchestrator
"""
from __future__ import annotations

import asyncio
import uuid
from datetime import datetime
from typing import Callable, Optional

import aiohttp

from core.config import ScanConfig
from core.engine import ScanSession, ScanStatus
from core.logger import scan_logger as logger
from core.worker import ProgressTracker, ScanCancelledException

# Module imports
from modules import (
    subdomains as sub_mod,
    dnsintel as dns_mod,
    httpintel as http_mod,
    sslintel as ssl_mod,
    technologies as tech_mod,
    cdn as cdn_mod,
    waf as waf_mod,
    headers as hdr_mod,
    ports as port_mod,
    takeover as takeover_mod,
    whois as whois_mod,
    asn as asn_mod,
    javascript as js_mod,
    favicon as fav_mod,
)


class ReconXScanner:
    """Main scanning orchestrator."""

    def __init__(self, config: ScanConfig, on_progress: Optional[Callable] = None):
        self.config = config
        self.on_progress = on_progress or (lambda *a: None)
        self._cancelled = False
        self.session: Optional[ScanSession] = None

    def cancel(self) -> None:
        self._cancelled = True
        logger.info("Scan cancellation requested")

    def _check_cancelled(self) -> None:
        if self._cancelled:
            raise ScanCancelledException("Scan was cancelled by user")

    def _emit(self, task: str, progress: int) -> None:
        if self.session:
            self.session.current_task = task
            self.session.progress = progress
        self.on_progress(task, progress)

    async def run(self) -> ScanSession:
        scan_id = str(uuid.uuid4())[:8].upper()
        self.session = ScanSession(
            scan_id=scan_id,
            target=self.config.target,
            status=ScanStatus.RUNNING,
        )
        logger.info(f"[{scan_id}] Starting scan for: {self.config.target}")

        connector = aiohttp.TCPConnector(
            limit=self.config.threads,
            ssl=False,
            ttl_dns_cache=300,
        )
        timeout = aiohttp.ClientTimeout(total=self.config.timeout)
        headers = {"User-Agent": self.config.user_agent}

        async with aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            headers=headers,
        ) as http:
            try:
                # Phase 1: Subdomain Enumeration (0-20%)
                self._emit("Enumerating subdomains...", 5)
                raw_subs = await sub_mod.enumerate(self.config.target, self.config.sources, http)
                for sub, source in raw_subs:
                    self.session.add_subdomain(sub, source)
                logger.info(f"Found {len(self.session.raw_subdomains)} unique subdomains")
                self._check_cancelled()

                # Phase 2: DNS Resolution (20-35%)
                self._emit("Resolving DNS records...", 20)
                if self.config.resolve_dns:
                    await dns_mod.resolve_all(self.session.subdomains, self.config)
                self._check_cancelled()

                # Phase 3: Live Host Detection + HTTP (35-55%)
                self._emit("Probing live hosts...", 35)
                if self.config.check_live or self.config.fingerprint_http:
                    await http_mod.probe_all(self.session.subdomains, http, self.config)
                self._check_cancelled()

                # Phase 4: SSL Analysis (55-62%)
                self._emit("Analyzing SSL certificates...", 55)
                live = {k: v for k, v in self.session.subdomains.items() if v.is_live}
                if self.config.check_ssl:
                    await ssl_mod.analyze_all(live, self.config)
                self._check_cancelled()

                # Phase 5: Tech / CDN / WAF Detection (62-72%)
                self._emit("Detecting technologies & CDN...", 62)
                if self.config.detect_tech:
                    tech_mod.detect_all(live)
                if self.config.detect_cdn:
                    cdn_mod.detect_all(live)
                if self.config.detect_waf:
                    waf_mod.detect_all(live)
                if self.config.audit_headers:
                    hdr_mod.audit_all(live)
                self._check_cancelled()

                # Phase 6: Port Scanning (72-82%)
                self._emit("Scanning ports...", 72)
                if self.config.scan_ports:
                    ports = self.config.custom_ports or None
                    await port_mod.scan_all(live, ports, self.config)
                self._check_cancelled()

                # Phase 7: Takeover Check (82-86%)
                self._emit("Checking subdomain takeover...", 82)
                if self.config.check_takeover:
                    await takeover_mod.check_all(self.session.subdomains, http, self.config)
                self._check_cancelled()

                # Phase 8: WHOIS + ASN (86-90%)
                self._emit("Fetching WHOIS & ASN data...", 86)
                if self.config.whois_lookup:
                    await whois_mod.lookup_all(live, self.config)
                    await asn_mod.lookup_all(live, http, self.config)
                self._check_cancelled()

                # Phase 9: JS Endpoints + Favicon (90-95%)
                self._emit("Extracting JS endpoints & favicon...", 90)
                if self.config.extract_js:
                    await js_mod.extract_all(live, http, self.config)
                if self.config.favicon_hash:
                    await fav_mod.hash_all(live, http, self.config)
                self._check_cancelled()

                # Phase 10: Screenshots (95-99%)
                if self.config.take_screenshots:
                    self._emit("Taking screenshots...", 95)
                    from modules import screenshots as ss_mod
                    await ss_mod.capture_all(live, self.config)

                self._emit("Finalizing results...", 99)
                self.session.compute_stats()
                self.session.status = ScanStatus.COMPLETED
                self.session.completed_at = datetime.now().isoformat()
                self._emit("Scan complete!", 100)
                logger.info(
                    f"[{scan_id}] Scan complete. "
                    f"{self.session.stats.get('total_subdomains', 0)} subdomains, "
                    f"{self.session.stats.get('live_hosts', 0)} live."
                )

            except ScanCancelledException:
                self.session.status = ScanStatus.CANCELLED
                self.session.completed_at = datetime.now().isoformat()
                self.session.compute_stats()
                logger.warning(f"[{scan_id}] Scan cancelled")

            except Exception as exc:
                self.session.status = ScanStatus.FAILED
                self.session.errors.append(str(exc))
                self.session.completed_at = datetime.now().isoformat()
                self.session.compute_stats()
                logger.error(f"[{scan_id}] Scan failed: {exc}", exc_info=True)

        return self.session

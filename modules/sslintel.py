"""
ReconX - SSL/TLS Analysis Module
"""
from __future__ import annotations
import asyncio
import ssl
import socket
from datetime import datetime
from typing import Dict
from core.config import ScanConfig
from core.engine import SubdomainResult
from core.logger import get_logger

logger = get_logger("ssl")


async def analyze_host(sub: str, result: SubdomainResult, config: ScanConfig) -> None:
    loop = asyncio.get_event_loop()
    def _fetch():
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((sub, 443), timeout=config.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=sub) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()
                    return cert, cipher, version
        except Exception:
            return None, None, None

    cert, cipher, version = await loop.run_in_executor(None, _fetch)
    if not cert:
        return
    issues = []
    ssl_info = {"version": version, "cipher": cipher[0] if cipher else None}

    # Subject / CN
    subject = dict(x[0] for x in cert.get("subject", []))
    ssl_info["cn"] = subject.get("commonName", "")

    # SANs
    sans = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
    ssl_info["sans"] = sans

    # Issuer
    issuer = dict(x[0] for x in cert.get("issuer", []))
    ssl_info["issuer"] = issuer.get("organizationName", "")

    # Expiry
    not_after = cert.get("notAfter", "")
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            ssl_info["expiry"] = expiry.isoformat()
            days_left = (expiry - datetime.utcnow()).days
            ssl_info["days_left"] = days_left
            if days_left < 0:
                issues.append("Certificate EXPIRED")
            elif days_left < 30:
                issues.append(f"Expires in {days_left} days")
        except Exception:
            pass

    if version in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
        issues.append(f"Weak protocol: {version}")

    result.ssl_info = ssl_info
    result.ssl_issues = issues


async def analyze_all(subdomains: Dict[str, SubdomainResult], config: ScanConfig) -> None:
    sem = asyncio.Semaphore(30)
    async def _safe(sub, result):
        async with sem:
            await analyze_host(sub, result, config)
    live_https = {s: r for s, r in subdomains.items() if r.https_status and r.https_status < 500}
    await asyncio.gather(*[_safe(s, r) for s, r in live_https.items()], return_exceptions=True)
    logger.info(f"SSL analysis complete for {len(live_https)} hosts")

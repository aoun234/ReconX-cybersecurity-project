"""
ReconX - Port Scanner Module (Async TCP Connect)
"""
from __future__ import annotations
import asyncio
from typing import Dict, List, Optional
from core.config import COMMON_PORTS, ScanConfig
from core.engine import SubdomainResult
from core.logger import get_logger

logger = get_logger("ports")

PORT_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 587: "SMTP-TLS", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 2181: "ZooKeeper", 3000: "Node",
    3306: "MySQL", 3389: "RDP", 4443: "HTTPS-Alt", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 6443: "K8s-API", 7070: "WebApp",
    8000: "HTTP-Alt", 8008: "HTTP-Alt", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 8888: "Jupyter", 9000: "PHP-FPM",
    9090: "Prometheus", 9200: "Elasticsearch", 9300: "ES-Cluster",
    10000: "Webmin", 27017: "MongoDB", 27018: "MongoDB-Shard",
}


async def scan_host(ip: str, ports: List[int], config: ScanConfig) -> List[int]:
    open_ports = []
    sem = asyncio.Semaphore(100)
    async def check_port(port: int):
        async with sem:
            try:
                conn = asyncio.open_connection(ip, port)
                _, writer = await asyncio.wait_for(conn, timeout=2)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                open_ports.append(port)
            except Exception:
                pass
    await asyncio.gather(*[check_port(p) for p in ports])
    return sorted(open_ports)


async def scan_all(subdomains: Dict[str, SubdomainResult], custom_ports: Optional[List[int]], config: ScanConfig) -> None:
    ports = custom_ports if custom_ports else COMMON_PORTS
    tasks = []
    sem = asyncio.Semaphore(20)
    async def _safe(result):
        async with sem:
            if not result.ip_addresses:
                return
            ip = result.ip_addresses[0]
            result.open_ports = await scan_host(ip, ports, config)
    await asyncio.gather(*[_safe(r) for r in subdomains.values()], return_exceptions=True)
    logger.info("Port scanning complete")

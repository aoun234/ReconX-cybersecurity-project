"""
ReconX - Scan Result Models & Engine State
"""
from __future__ import annotations
import asyncio
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set


class ScanStatus(str, Enum):
    IDLE = "idle"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class SubdomainResult:
    """Result for a single subdomain."""
    subdomain: str
    sources: List[str] = field(default_factory=list)
    ip_addresses: List[str] = field(default_factory=list)
    cname: Optional[str] = None
    dns_records: Dict[str, Any] = field(default_factory=dict)
    is_live: bool = False
    http_status: Optional[int] = None
    https_status: Optional[int] = None
    title: Optional[str] = None
    final_url: Optional[str] = None
    response_time: Optional[float] = None
    server: Optional[str] = None
    headers: Dict[str, str] = field(default_factory=dict)
    technologies: List[str] = field(default_factory=list)
    cdn: Optional[str] = None
    waf: Optional[str] = None
    ssl_info: Optional[Dict[str, Any]] = None
    ssl_issues: List[str] = field(default_factory=list)
    security_score: int = 0
    security_headers: Dict[str, bool] = field(default_factory=dict)
    open_ports: List[int] = field(default_factory=list)
    takeover_vulnerable: bool = False
    takeover_service: Optional[str] = None
    js_endpoints: List[str] = field(default_factory=list)
    favicon_hash: Optional[str] = None
    screenshot_path: Optional[str] = None
    whois_data: Optional[Dict[str, Any]] = None
    asn_data: Optional[Dict[str, Any]] = None
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> dict:
        return {
            "subdomain": self.subdomain,
            "sources": self.sources,
            "ip_addresses": self.ip_addresses,
            "cname": self.cname,
            "dns_records": self.dns_records,
            "is_live": self.is_live,
            "http_status": self.http_status,
            "https_status": self.https_status,
            "title": self.title,
            "final_url": self.final_url,
            "response_time": self.response_time,
            "server": self.server,
            "technologies": self.technologies,
            "cdn": self.cdn,
            "waf": self.waf,
            "ssl_info": self.ssl_info,
            "ssl_issues": self.ssl_issues,
            "security_score": self.security_score,
            "security_headers": self.security_headers,
            "open_ports": self.open_ports,
            "takeover_vulnerable": self.takeover_vulnerable,
            "takeover_service": self.takeover_service,
            "js_endpoints": self.js_endpoints,
            "favicon_hash": self.favicon_hash,
            "screenshot_path": self.screenshot_path,
            "timestamp": self.timestamp,
        }


@dataclass
class ScanSession:
    """Holds all data for a scanning session."""
    scan_id: str
    target: str
    started_at: str = field(default_factory=lambda: datetime.now().isoformat())
    completed_at: Optional[str] = None
    status: ScanStatus = ScanStatus.IDLE
    subdomains: Dict[str, SubdomainResult] = field(default_factory=dict)
    raw_subdomains: Set[str] = field(default_factory=set)
    progress: int = 0
    current_task: str = ""
    errors: List[str] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)

    def add_subdomain(self, sub: str, source: str) -> SubdomainResult:
        self.raw_subdomains.add(sub)
        if sub not in self.subdomains:
            self.subdomains[sub] = SubdomainResult(subdomain=sub)
        result = self.subdomains[sub]
        if source not in result.sources:
            result.sources.append(source)
        return result

    def compute_stats(self) -> Dict[str, Any]:
        results = list(self.subdomains.values())
        live = [r for r in results if r.is_live]
        vuln = [r for r in results if r.takeover_vulnerable]
        ssl_issues = [r for r in results if r.ssl_issues]
        all_ports = []
        for r in live:
            all_ports.extend(r.open_ports)
        all_tech: Set[str] = set()
        for r in live:
            all_tech.update(r.technologies)
        cdns = [r.cdn for r in live if r.cdn]
        wafs = [r.waf for r in live if r.waf]
        scores = [r.security_score for r in live if r.security_score > 0]

        self.stats = {
            "total_subdomains": len(results),
            "live_hosts": len(live),
            "dead_hosts": len(results) - len(live),
            "open_ports": len(set(all_ports)),
            "unique_ports": sorted(set(all_ports)),
            "technologies": sorted(all_tech),
            "tech_count": len(all_tech),
            "cdn_usage": len(cdns),
            "waf_usage": len(wafs),
            "ssl_issues": len(ssl_issues),
            "takeover_vulnerable": len(vuln),
            "avg_security_score": round(sum(scores) / len(scores), 1) if scores else 0,
            "sources_used": sorted({s for r in results for s in r.sources}),
        }
        return self.stats

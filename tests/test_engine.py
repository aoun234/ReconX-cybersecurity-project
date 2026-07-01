"""
ReconX - Engine Integration Tests
"""
import pytest
from core.engine import ScanSession, SubdomainResult, ScanStatus


def test_session_status_lifecycle():
    session = ScanSession(scan_id="T001", target="example.com")
    assert session.status == ScanStatus.IDLE
    session.status = ScanStatus.RUNNING
    assert session.status == ScanStatus.RUNNING
    session.status = ScanStatus.COMPLETED
    assert session.status == ScanStatus.COMPLETED


def test_empty_session_stats():
    session = ScanSession(scan_id="T002", target="empty.com")
    stats = session.compute_stats()
    assert stats["total_subdomains"] == 0
    assert stats["live_hosts"] == 0
    assert stats["avg_security_score"] == 0


def test_result_ssl_tracking():
    r = SubdomainResult(subdomain="ssl.example.com")
    r.ssl_issues = ["Certificate EXPIRED", "Weak protocol: TLSv1"]
    assert len(r.ssl_issues) == 2

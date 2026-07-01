"""
ReconX - Dashboard Page
"""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QScrollArea, QGridLayout, QSizePolicy
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QColor

from gui.widgets.stat_card import StatCard


class DashboardPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(20)

        # Header
        header = QLabel("⚡ ReconX Dashboard")
        header.setFont(QFont("Segoe UI", 22, QFont.Bold))
        header.setStyleSheet("color: #00d4ff;")
        layout.addWidget(header)

        sub = QLabel("Attack Surface Management & Reconnaissance Platform")
        sub.setStyleSheet("color: #8b949e; font-size: 13px;")
        layout.addWidget(sub)

        # Stat cards row
        stats_frame = QFrame()
        stats_layout = QHBoxLayout(stats_frame)
        stats_layout.setSpacing(12)
        stats_layout.setContentsMargins(0, 0, 0, 0)

        self.card_subdomains = StatCard("Total Subdomains", "0", "#00d4ff")
        self.card_live = StatCard("Live Hosts", "0", "#3fb950")
        self.card_ports = StatCard("Open Ports", "0", "#d29922")
        self.card_ssl = StatCard("SSL Issues", "0", "#f85149")
        self.card_tech = StatCard("Technologies", "0", "#a371f7")
        self.card_vuln = StatCard("Takeover Vulns", "0", "#f85149")
        self.card_score = StatCard("Avg Security Score", "0", "#3fb950")
        self.card_cdn = StatCard("CDN Protected", "0", "#00d4ff")

        for card in [
            self.card_subdomains, self.card_live, self.card_ports,
            self.card_ssl, self.card_tech, self.card_vuln,
            self.card_score, self.card_cdn
        ]:
            stats_layout.addWidget(card)

        layout.addWidget(stats_frame)

        # Middle section: Recent activity + tech breakdown
        mid_layout = QHBoxLayout()
        mid_layout.setSpacing(16)

        # Recent findings
        findings_frame = self._make_section("📋 Recent Findings")
        self.findings_content = QVBoxLayout()
        self.findings_content.setSpacing(4)
        self._no_data_label = QLabel("No scan data yet. Start a scan from the Scan tab.")
        self._no_data_label.setStyleSheet("color: #8b949e; padding: 16px;")
        self.findings_content.addWidget(self._no_data_label)
        findings_frame.layout().addLayout(self.findings_content)
        mid_layout.addWidget(findings_frame, 2)

        # Tech breakdown
        tech_frame = self._make_section("🔧 Technology Breakdown")
        self.tech_layout = QVBoxLayout()
        self._no_tech_label = QLabel("No technology data yet.")
        self._no_tech_label.setStyleSheet("color: #8b949e; padding: 16px;")
        self.tech_layout.addWidget(self._no_tech_label)
        tech_frame.layout().addLayout(self.tech_layout)
        mid_layout.addWidget(tech_frame, 1)

        layout.addLayout(mid_layout)

        # Bottom: Sources used
        sources_frame = self._make_section("🌐 Enumeration Sources")
        self.sources_layout = QHBoxLayout()
        self.sources_layout.setSpacing(8)
        sources_frame.layout().addLayout(self.sources_layout)
        self._build_source_badges()
        layout.addWidget(sources_frame)

        layout.addStretch()

    def _make_section(self, title: str) -> QFrame:
        frame = QFrame()
        frame.setObjectName("SectionFrame")
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(8)
        lbl = QLabel(title)
        lbl.setFont(QFont("Segoe UI", 12, QFont.Bold))
        lbl.setStyleSheet("color: #c9d1d9;")
        layout.addWidget(lbl)
        sep = QFrame()
        sep.setFrameShape(QFrame.HLine)
        sep.setStyleSheet("color: #30363d;")
        layout.addWidget(sep)
        return frame

    def _build_source_badges(self):
        sources = [
            ("crt.sh", "#00d4ff"), ("AlienVault OTX", "#3fb950"),
            ("RapidDNS", "#d29922"), ("URLScan.io", "#a371f7"),
            ("Anubis", "#f85149"), ("ThreatCrowd", "#00d4ff"),
        ]
        for name, color in sources:
            badge = QLabel(f" {name} ")
            badge.setStyleSheet(
                f"background: rgba(0,0,0,0.3); color: {color}; "
                f"border: 1px solid {color}; border-radius: 10px; "
                f"padding: 4px 10px; font-size: 11px;"
            )
            self.sources_layout.addWidget(badge)
        self.sources_layout.addStretch()

    def update_from_stats(self, stats: dict):
        self.card_subdomains.set_value(stats.get("total_subdomains", 0))
        self.card_live.set_value(stats.get("live_hosts", 0))
        self.card_ports.set_value(stats.get("open_ports", 0))
        self.card_ssl.set_value(stats.get("ssl_issues", 0))
        self.card_tech.set_value(stats.get("tech_count", 0))
        self.card_vuln.set_value(stats.get("takeover_vulnerable", 0))
        self.card_score.set_value(stats.get("avg_security_score", 0))
        self.card_cdn.set_value(stats.get("cdn_usage", 0))

        # Update tech breakdown
        while self.tech_layout.count():
            item = self.tech_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        techs = stats.get("technologies", [])
        if techs:
            for tech in techs[:10]:
                lbl = QLabel(f"• {tech}")
                lbl.setStyleSheet("color: #a371f7; padding: 2px 0;")
                self.tech_layout.addWidget(lbl)
        else:
            lbl = QLabel("No technologies detected.")
            lbl.setStyleSheet("color: #8b949e;")
            self.tech_layout.addWidget(lbl)
        self.tech_layout.addStretch()

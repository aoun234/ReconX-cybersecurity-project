"""
ReconX - Results Page
"""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QTabWidget, QFrame, QTextEdit, QSplitter,
    QListWidget, QListWidgetItem, QScrollArea
)
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont

from gui.widgets.table import ResultsTable
from core.engine import ScanSession, SubdomainResult


class ResultDetailPane(QFrame):
    """Shows detailed info for a selected subdomain."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("DetailPane")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)

        title = QLabel("🔍 Subdomain Details")
        title.setFont(QFont("Segoe UI", 12, QFont.Bold))
        title.setStyleSheet("color: #00d4ff;")
        layout.addWidget(title)

        self.detail_text = QTextEdit()
        self.detail_text.setReadOnly(True)
        self.detail_text.setFont(QFont("Consolas", 10))
        self.detail_text.setStyleSheet("background: #0d1117; border: none; color: #c9d1d9;")
        layout.addWidget(self.detail_text)

    def show_result(self, result: SubdomainResult):
        lines = [
            f"Subdomain:       {result.subdomain}",
            f"Live:            {'✓ Yes' if result.is_live else '✗ No'}",
            f"HTTP Status:     {result.http_status or '-'}",
            f"HTTPS Status:    {result.https_status or '-'}",
            f"Final URL:       {result.final_url or '-'}",
            f"Title:           {result.title or '-'}",
            f"Server:          {result.server or '-'}",
            f"Response Time:   {result.response_time or '-'}s",
            "",
            f"IP Addresses:    {', '.join(result.ip_addresses) or '-'}",
            f"CNAME:           {result.cname or '-'}",
            "",
            f"Technologies:    {', '.join(result.technologies) or 'None detected'}",
            f"CDN:             {result.cdn or 'None'}",
            f"WAF:             {result.waf or 'None'}",
            "",
            f"Security Score:  {result.security_score}/100",
            "",
            "Security Headers:",
        ]
        for hdr, present in result.security_headers.items():
            mark = "✓" if present else "✗"
            lines.append(f"  {mark} {hdr}")

        if result.ssl_info:
            lines += [
                "",
                "SSL/TLS:",
                f"  CN:      {result.ssl_info.get('cn', '-')}",
                f"  Issuer:  {result.ssl_info.get('issuer', '-')}",
                f"  Expiry:  {result.ssl_info.get('expiry', '-')}",
                f"  Version: {result.ssl_info.get('version', '-')}",
            ]
            if result.ssl_info.get("sans"):
                lines.append(f"  SANs:    {', '.join(result.ssl_info['sans'][:5])}")
        if result.ssl_issues:
            lines.append(f"  Issues:  {'; '.join(result.ssl_issues)}")

        if result.open_ports:
            lines += ["", f"Open Ports:      {', '.join(str(p) for p in result.open_ports)}"]

        if result.takeover_vulnerable:
            lines += ["", f"⚠ TAKEOVER VULNERABLE: {result.takeover_service}"]

        if result.js_endpoints:
            lines += ["", f"JS Endpoints ({len(result.js_endpoints)}):"]
            for ep in result.js_endpoints[:10]:
                lines.append(f"  {ep}")

        if result.favicon_hash:
            lines += ["", f"Favicon Hash:    {result.favicon_hash}"]

        if result.asn_data:
            asn = result.asn_data
            lines += ["", f"ASN:             {asn.get('asn', '-')} | {asn.get('org', '-')}",
                      f"Location:        {asn.get('city', '-')}, {asn.get('country', '-')}"]

        self.detail_text.setPlainText("\n".join(lines))


class ResultsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._session: ScanSession = None
        self._all_results = []
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(12)

        # Header + filter
        top = QHBoxLayout()
        header = QLabel("📊 Scan Results")
        header.setFont(QFont("Segoe UI", 20, QFont.Bold))
        header.setStyleSheet("color: #00d4ff;")
        top.addWidget(header)
        top.addStretch()

        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("Filter subdomains...")
        self.filter_input.setMinimumWidth(220)
        self.filter_input.textChanged.connect(self._filter_results)
        top.addWidget(QLabel("Filter:"))
        top.addWidget(self.filter_input)

        self.btn_live_only = QPushButton("Live Only")
        self.btn_live_only.setCheckable(True)
        self.btn_live_only.clicked.connect(self._filter_results)
        top.addWidget(self.btn_live_only)

        layout.addLayout(top)

        # Summary bar
        self.summary_label = QLabel("No scan loaded.")
        self.summary_label.setStyleSheet("color: #8b949e; font-size: 12px;")
        layout.addWidget(self.summary_label)

        # Splitter: table | detail
        splitter = QSplitter(Qt.Horizontal)

        # Tab widget for table views
        self.tabs = QTabWidget()
        self.table_all = ResultsTable()
        self.table_live = ResultsTable()
        self.table_vulns = ResultsTable()
        self.tabs.addTab(self.table_all, "All")
        self.tabs.addTab(self.table_live, "Live")
        self.tabs.addTab(self.table_vulns, "⚠ Takeover")

        for tbl in [self.table_all, self.table_live, self.table_vulns]:
            tbl.selectionModel().selectionChanged.connect(
                lambda sel, t=tbl: self._on_row_selected(t)
            )

        splitter.addWidget(self.tabs)
        self.detail_pane = ResultDetailPane()
        splitter.addWidget(self.detail_pane)
        splitter.setSizes([700, 340])
        layout.addWidget(splitter)

    def _on_row_selected(self, table: ResultsTable):
        row = table.currentRow()
        if row < 0:
            return
        sub = table.item(row, 0)
        if sub and self._session:
            result = self._session.subdomains.get(sub.text())
            if result:
                self.detail_pane.show_result(result)

    def load_session(self, session: ScanSession):
        self._session = session
        self._all_results = list(session.subdomains.values())
        self._refresh_tables(self._all_results)
        stats = session.stats
        self.summary_label.setText(
            f"Target: {session.target} | "
            f"Subdomains: {stats.get('total_subdomains', 0)} | "
            f"Live: {stats.get('live_hosts', 0)} | "
            f"Takeover Vulns: {stats.get('takeover_vulnerable', 0)}"
        )

    def _filter_results(self):
        if not self._session:
            return
        text = self.filter_input.text().strip().lower()
        live_only = self.btn_live_only.isChecked()
        filtered = [
            r for r in self._all_results
            if (not text or text in r.subdomain.lower())
            and (not live_only or r.is_live)
        ]
        self._refresh_tables(filtered)

    def _refresh_tables(self, results: list):
        self.table_all.populate(results)
        self.table_live.populate([r for r in results if r.is_live])
        self.table_vulns.populate([r for r in results if r.takeover_vulnerable])
        self.tabs.setTabText(0, f"All ({len(results)})")
        self.tabs.setTabText(1, f"Live ({sum(1 for r in results if r.is_live)})")
        self.tabs.setTabText(2, f"⚠ Takeover ({sum(1 for r in results if r.takeover_vulnerable)})")

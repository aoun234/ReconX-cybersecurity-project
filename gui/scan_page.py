"""
ReconX - Scan Configuration Page
"""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QCheckBox, QSpinBox, QGroupBox, QGridLayout,
    QProgressBar, QTextEdit, QFrame, QScrollArea
)
from PySide6.QtCore import Qt, Signal, QThread, QObject
from PySide6.QtGui import QFont

from core.config import ScanConfig
from core.logger import get_logger

logger = get_logger("scan_page")


class ScanWorkerSignals(QObject):
    progress = Signal(str, int)
    finished = Signal(object)
    error = Signal(str)


class ScanWorkerThread(QThread):
    def __init__(self, config: ScanConfig):
        super().__init__()
        self.config = config
        self.signals = ScanWorkerSignals()
        self._scanner = None

    def run(self):
        import asyncio
        from core.scanner import ReconXScanner
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            self._scanner = ReconXScanner(
                config=self.config,
                on_progress=lambda task, pct: self.signals.progress.emit(task, pct)
            )
            session = loop.run_until_complete(self._scanner.run())
            self.signals.finished.emit(session)
        except Exception as e:
            self.signals.error.emit(str(e))
        finally:
            loop.close()

    def cancel(self):
        if self._scanner:
            self._scanner.cancel()


class ScanPage(QWidget):
    scan_started = Signal()
    scan_finished = Signal(object)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._worker: ScanWorkerThread = None
        self._build_ui()

    def _build_ui(self):
        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)

        # Header
        header = QLabel("🔍 New Scan")
        header.setFont(QFont("Segoe UI", 20, QFont.Bold))
        header.setStyleSheet("color: #00d4ff;")
        layout.addWidget(header)

        # Target input
        target_group = QGroupBox("Target")
        tgl = QHBoxLayout(target_group)
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("e.g. example.com")
        self.target_input.setMinimumHeight(38)
        self.target_input.setFont(QFont("Consolas", 13))
        tgl.addWidget(QLabel("Domain:"))
        tgl.addWidget(self.target_input)
        layout.addWidget(target_group)

        # Options grid
        opts_group = QGroupBox("Scan Options")
        opts_grid = QGridLayout(opts_group)
        opts_grid.setSpacing(10)

        self.chk_dns = self._chk("DNS Resolution", True)
        self.chk_live = self._chk("Live Host Detection", True)
        self.chk_http = self._chk("HTTP Fingerprinting", True)
        self.chk_ssl = self._chk("SSL Analysis", True)
        self.chk_tech = self._chk("Technology Detection", True)
        self.chk_cdn = self._chk("CDN Detection", True)
        self.chk_waf = self._chk("WAF Detection", True)
        self.chk_headers = self._chk("Security Headers Audit", True)
        self.chk_ports = self._chk("Port Scanning", True)
        self.chk_takeover = self._chk("Subdomain Takeover Check", True)
        self.chk_whois = self._chk("WHOIS / ASN Lookup", True)
        self.chk_js = self._chk("JS Endpoint Extraction", True)
        self.chk_favicon = self._chk("Favicon Hashing", True)
        self.chk_screenshots = self._chk("Website Screenshots (Playwright)", False)

        checks = [
            self.chk_dns, self.chk_live, self.chk_http, self.chk_ssl,
            self.chk_tech, self.chk_cdn, self.chk_waf, self.chk_headers,
            self.chk_ports, self.chk_takeover, self.chk_whois,
            self.chk_js, self.chk_favicon, self.chk_screenshots,
        ]
        for i, chk in enumerate(checks):
            opts_grid.addWidget(chk, i // 3, i % 3)
        layout.addWidget(opts_group)

        # Performance settings
        perf_group = QGroupBox("Performance")
        perf_layout = QHBoxLayout(perf_group)
        perf_layout.setSpacing(24)

        self.spin_threads = self._spinbox("Threads:", 1, 200, 50)
        self.spin_timeout = self._spinbox("Timeout (s):", 1, 60, 10)

        perf_layout.addWidget(self.spin_threads[0])
        perf_layout.addWidget(self.spin_threads[1])
        perf_layout.addSpacing(16)
        perf_layout.addWidget(self.spin_timeout[0])
        perf_layout.addWidget(self.spin_timeout[1])
        perf_layout.addStretch()
        layout.addWidget(perf_group)

        # Sources group
        src_group = QGroupBox("Enumeration Sources")
        src_layout = QHBoxLayout(src_group)
        self.src_crtsh = self._chk("crt.sh", True)
        self.src_alienvault = self._chk("AlienVault OTX", True)
        self.src_rapiddns = self._chk("RapidDNS", True)
        self.src_urlscan = self._chk("URLScan.io", True)
        self.src_anubis = self._chk("Anubis", True)
        self.src_threatcrowd = self._chk("ThreatCrowd", True)
        for src in [self.src_crtsh, self.src_alienvault, self.src_rapiddns,
                    self.src_urlscan, self.src_anubis, self.src_threatcrowd]:
            src_layout.addWidget(src)
        src_layout.addStretch()
        layout.addWidget(src_group)

        # Progress
        prog_group = QGroupBox("Scan Progress")
        prog_layout = QVBoxLayout(prog_group)
        self.progress_bar = QProgressBar()
        self.progress_bar.setMinimum(0)
        self.progress_bar.setMaximum(100)
        self.progress_bar.setValue(0)
        self.progress_bar.setMinimumHeight(22)
        self.task_label = QLabel("Ready to scan.")
        self.task_label.setStyleSheet("color: #8b949e; font-size: 12px;")
        self.log_output = QTextEdit()
        self.log_output.setReadOnly(True)
        self.log_output.setMaximumHeight(140)
        self.log_output.setFont(QFont("Consolas", 10))
        self.log_output.setStyleSheet("background: #0d1117; color: #3fb950; border: none;")
        prog_layout.addWidget(self.progress_bar)
        prog_layout.addWidget(self.task_label)
        prog_layout.addWidget(self.log_output)
        layout.addWidget(prog_group)

        # Action buttons
        btn_layout = QHBoxLayout()
        self.btn_start = QPushButton("▶  Start Scan")
        self.btn_start.setMinimumHeight(40)
        self.btn_start.setFont(QFont("Segoe UI", 12, QFont.Bold))
        self.btn_start.setStyleSheet(
            "background: #00d4ff; color: #0d1117; border-radius: 6px; padding: 0 24px;"
        )
        self.btn_cancel = QPushButton("⏹  Cancel")
        self.btn_cancel.setMinimumHeight(40)
        self.btn_cancel.setEnabled(False)
        self.btn_cancel.setFont(QFont("Segoe UI", 12))

        self.btn_start.clicked.connect(self._start_scan)
        self.btn_cancel.clicked.connect(self._cancel_scan)

        btn_layout.addWidget(self.btn_start)
        btn_layout.addWidget(self.btn_cancel)
        btn_layout.addStretch()
        layout.addLayout(btn_layout)
        layout.addStretch()

        scroll.setWidget(container)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

    def _chk(self, label: str, checked: bool) -> QCheckBox:
        cb = QCheckBox(label)
        cb.setChecked(checked)
        return cb

    def _spinbox(self, label: str, min_: int, max_: int, default: int):
        lbl = QLabel(label)
        sb = QSpinBox()
        sb.setRange(min_, max_)
        sb.setValue(default)
        sb.setMinimumWidth(70)
        return lbl, sb

    def _build_config(self) -> ScanConfig:
        sources = []
        if self.src_crtsh.isChecked(): sources.append("crtsh")
        if self.src_alienvault.isChecked(): sources.append("alienvault")
        if self.src_rapiddns.isChecked(): sources.append("rapiddns")
        if self.src_urlscan.isChecked(): sources.append("urlscan")
        if self.src_anubis.isChecked(): sources.append("anubis")
        if self.src_threatcrowd.isChecked(): sources.append("threatcrowd")
        return ScanConfig(
            target=self.target_input.text().strip(),
            threads=self.spin_threads[1].value(),
            timeout=self.spin_timeout[1].value(),
            resolve_dns=self.chk_dns.isChecked(),
            check_live=self.chk_live.isChecked(),
            fingerprint_http=self.chk_http.isChecked(),
            check_ssl=self.chk_ssl.isChecked(),
            detect_tech=self.chk_tech.isChecked(),
            detect_cdn=self.chk_cdn.isChecked(),
            detect_waf=self.chk_waf.isChecked(),
            audit_headers=self.chk_headers.isChecked(),
            scan_ports=self.chk_ports.isChecked(),
            check_takeover=self.chk_takeover.isChecked(),
            whois_lookup=self.chk_whois.isChecked(),
            extract_js=self.chk_js.isChecked(),
            favicon_hash=self.chk_favicon.isChecked(),
            take_screenshots=self.chk_screenshots.isChecked(),
            sources=sources,
        )

    def _start_scan(self):
        target = self.target_input.text().strip()
        if not target:
            self.log_output.append("[ERROR] Please enter a target domain.")
            return
        config = self._build_config()
        self.btn_start.setEnabled(False)
        self.btn_cancel.setEnabled(True)
        self.progress_bar.setValue(0)
        self.log_output.clear()
        self.log_output.append(f"[*] Starting scan for: {target}")
        self.scan_started.emit()
        self._worker = ScanWorkerThread(config)
        self._worker.signals.progress.connect(self._on_progress)
        self._worker.signals.finished.connect(self._on_finished)
        self._worker.signals.error.connect(self._on_error)
        self._worker.start()

    def _cancel_scan(self):
        if self._worker:
            self._worker.cancel()
            self.log_output.append("[!] Cancelling scan...")
            self.btn_cancel.setEnabled(False)

    def _on_progress(self, task: str, pct: int):
        self.progress_bar.setValue(pct)
        self.task_label.setText(task)
        self.log_output.append(f"[{pct:3d}%] {task}")

    def _on_finished(self, session):
        self.btn_start.setEnabled(True)
        self.btn_cancel.setEnabled(False)
        self.log_output.append(
            f"[✓] Scan complete! "
            f"{session.stats.get('total_subdomains', 0)} subdomains, "
            f"{session.stats.get('live_hosts', 0)} live."
        )
        self.scan_finished.emit(session)

    def _on_error(self, err: str):
        self.btn_start.setEnabled(True)
        self.btn_cancel.setEnabled(False)
        self.log_output.append(f"[ERROR] {err}")

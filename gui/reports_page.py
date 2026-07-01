"""
ReconX - Reports Page
"""
from pathlib import Path
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QListWidget, QListWidgetItem, QFrame, QMessageBox, QFileDialog
)
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont

from core.config import EXPORTS_DIR, REPORTS_DIR
from core.engine import ScanSession
from core.scheduler import ExportManager
from core.logger import get_logger

logger = get_logger("reports_page")


class ReportsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._session: ScanSession = None
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)

        header = QLabel("📄 Reports & Exports")
        header.setFont(QFont("Segoe UI", 20, QFont.Bold))
        header.setStyleSheet("color: #00d4ff;")
        layout.addWidget(header)

        # Export buttons
        export_frame = QFrame()
        export_frame.setObjectName("SectionFrame")
        exp_layout = QVBoxLayout(export_frame)
        exp_layout.setContentsMargins(16, 12, 16, 12)

        exp_title = QLabel("Export Current Scan")
        exp_title.setFont(QFont("Segoe UI", 13, QFont.Bold))
        exp_title.setStyleSheet("color: #c9d1d9;")
        exp_layout.addWidget(exp_title)

        btn_row = QHBoxLayout()
        self.btn_json = self._export_btn("Export JSON", "#00d4ff")
        self.btn_csv = self._export_btn("Export CSV", "#3fb950")
        self.btn_html = self._export_btn("Export HTML Report", "#d29922")

        self.btn_json.clicked.connect(self._export_json)
        self.btn_csv.clicked.connect(self._export_csv)
        self.btn_html.clicked.connect(self._export_html)

        for btn in [self.btn_json, self.btn_csv, self.btn_html]:
            btn_row.addWidget(btn)
        btn_row.addStretch()
        exp_layout.addLayout(btn_row)

        self.export_status = QLabel("")
        self.export_status.setStyleSheet("color: #3fb950; font-size: 12px;")
        exp_layout.addWidget(self.export_status)
        layout.addWidget(export_frame)

        # Saved reports list
        saved_frame = QFrame()
        saved_frame.setObjectName("SectionFrame")
        saved_layout = QVBoxLayout(saved_frame)
        saved_layout.setContentsMargins(16, 12, 16, 12)

        saved_title_row = QHBoxLayout()
        saved_title = QLabel("Saved Reports")
        saved_title.setFont(QFont("Segoe UI", 13, QFont.Bold))
        saved_title.setStyleSheet("color: #c9d1d9;")
        saved_title_row.addWidget(saved_title)
        saved_title_row.addStretch()
        btn_refresh = QPushButton("↻ Refresh")
        btn_refresh.clicked.connect(self._refresh_list)
        saved_title_row.addWidget(btn_refresh)
        btn_open_dir = QPushButton("📁 Open Folder")
        btn_open_dir.clicked.connect(self._open_folder)
        saved_title_row.addWidget(btn_open_dir)
        saved_layout.addLayout(saved_title_row)

        self.report_list = QListWidget()
        self.report_list.setAlternatingRowColors(True)
        self.report_list.itemDoubleClicked.connect(self._open_report)
        saved_layout.addWidget(self.report_list)
        layout.addWidget(saved_frame)

        self._refresh_list()

    def _export_btn(self, label: str, color: str) -> QPushButton:
        btn = QPushButton(label)
        btn.setMinimumHeight(36)
        btn.setFont(QFont("Segoe UI", 11))
        btn.setStyleSheet(
            f"background: {color}22; color: {color}; "
            f"border: 1px solid {color}; border-radius: 5px; padding: 0 16px;"
        )
        return btn

    def _check_session(self) -> bool:
        if not self._session:
            QMessageBox.warning(self, "No Scan", "No scan data loaded. Run a scan first.")
            return False
        return True

    def _export_json(self):
        if not self._check_session(): return
        try:
            em = ExportManager(self._session)
            path = em.export_json()
            self.export_status.setText(f"✓ JSON exported: {path.name}")
            self._refresh_list()
        except Exception as e:
            self.export_status.setText(f"✗ Error: {e}")

    def _export_csv(self):
        if not self._check_session(): return
        try:
            em = ExportManager(self._session)
            path = em.export_csv()
            self.export_status.setText(f"✓ CSV exported: {path.name}")
            self._refresh_list()
        except Exception as e:
            self.export_status.setText(f"✗ Error: {e}")

    def _export_html(self):
        if not self._check_session(): return
        try:
            em = ExportManager(self._session)
            path = em.export_html()
            self.export_status.setText(f"✓ HTML report exported: {path.name}")
            self._refresh_list()
        except Exception as e:
            self.export_status.setText(f"✗ Error: {e}")

    def _refresh_list(self):
        self.report_list.clear()
        all_files = sorted(
            list(REPORTS_DIR.glob("*.html")) + list(EXPORTS_DIR.glob("*.*")),
            key=lambda f: f.stat().st_mtime, reverse=True
        )
        for f in all_files:
            size = f.stat().st_size
            item = QListWidgetItem(f"  {f.name}  ({size // 1024} KB)  [{f.suffix.upper()}]")
            item.setData(Qt.UserRole, str(f))
            self.report_list.addItem(item)

    def _open_report(self, item: QListWidgetItem):
        import subprocess, sys
        path = item.data(Qt.UserRole)
        if sys.platform.startswith("win"):
            subprocess.Popen(["start", "", path], shell=True)
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])

    def _open_folder(self):
        import subprocess, sys
        folder = str(REPORTS_DIR)
        if sys.platform.startswith("win"):
            subprocess.Popen(["explorer", folder])
        elif sys.platform == "darwin":
            subprocess.Popen(["open", folder])
        else:
            subprocess.Popen(["xdg-open", folder])

    def set_session(self, session: ScanSession):
        self._session = session
        self._refresh_list()

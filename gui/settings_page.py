"""
ReconX - Settings Page
"""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QCheckBox, QSpinBox, QComboBox, QGroupBox,
    QFormLayout, QFrame, QMessageBox
)
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont

from core.config import AppConfig
from core.logger import get_logger

logger = get_logger("settings")


class SettingsPage(QWidget):
    settings_changed = Signal(AppConfig)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._config = AppConfig.load()
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)

        header = QLabel("⚙ Settings")
        header.setFont(QFont("Segoe UI", 20, QFont.Bold))
        header.setStyleSheet("color: #00d4ff;")
        layout.addWidget(header)

        # Appearance
        appearance = QGroupBox("Appearance")
        af = QFormLayout(appearance)
        self.theme_combo = QComboBox()
        self.theme_combo.addItems(["dark", "light"])
        self.theme_combo.setCurrentText(self._config.theme)
        self.font_spin = QSpinBox()
        self.font_spin.setRange(9, 20)
        self.font_spin.setValue(self._config.font_size)
        af.addRow("Theme:", self.theme_combo)
        af.addRow("Font Size:", self.font_spin)
        layout.addWidget(appearance)

        # Scan defaults
        scan_grp = QGroupBox("Scan Defaults")
        sf = QFormLayout(scan_grp)
        self.auto_save = QCheckBox("Auto-save HTML report after each scan")
        self.auto_save.setChecked(self._config.auto_save_reports)
        self.max_scans = QSpinBox()
        self.max_scans.setRange(1, 10)
        self.max_scans.setValue(self._config.max_concurrent_scans)
        self.log_level = QComboBox()
        self.log_level.addItems(["DEBUG", "INFO", "WARNING", "ERROR"])
        self.log_level.setCurrentText(self._config.log_level)
        sf.addRow("", self.auto_save)
        sf.addRow("Max Concurrent Scans:", self.max_scans)
        sf.addRow("Log Level:", self.log_level)
        layout.addWidget(scan_grp)

        # Network
        net_grp = QGroupBox("Network")
        nf = QFormLayout(net_grp)
        self.proxy_input = QLineEdit()
        self.proxy_input.setPlaceholderText("http://127.0.0.1:8080 (optional)")
        self.proxy_input.setText(self._config.proxy or "")
        nf.addRow("HTTP Proxy:", self.proxy_input)
        layout.addWidget(net_grp)

        # Screenshots
        ss_grp = QGroupBox("Screenshots")
        ssf = QFormLayout(ss_grp)
        self.ss_width = QSpinBox()
        self.ss_width.setRange(800, 2560)
        self.ss_width.setValue(self._config.screenshot_width)
        self.ss_height = QSpinBox()
        self.ss_height.setRange(500, 1400)
        self.ss_height.setValue(self._config.screenshot_height)
        self.ss_fmt = QComboBox()
        self.ss_fmt.addItems(["png", "jpeg"])
        self.ss_fmt.setCurrentText(self._config.screenshot_format)
        ssf.addRow("Width:", self.ss_width)
        ssf.addRow("Height:", self.ss_height)
        ssf.addRow("Format:", self.ss_fmt)
        layout.addWidget(ss_grp)

        # About
        about_frame = QFrame()
        about_frame.setObjectName("SectionFrame")
        about_layout = QVBoxLayout(about_frame)
        about_layout.setContentsMargins(16, 12, 16, 12)
        about_text = QLabel(
            "ReconX v1.0.0 | Attack Surface Management & Reconnaissance Platform\n"
            "Built with Python 3.12 + PySide6 | Async Architecture\n"
            "GitHub: https://github.com/yourusername/reconx"
        )
        about_text.setStyleSheet("color: #8b949e; font-size: 11px;")
        about_layout.addWidget(about_text)
        layout.addWidget(about_frame)

        # Save button
        btn_row = QHBoxLayout()
        self.btn_save = QPushButton("💾  Save Settings")
        self.btn_save.setMinimumHeight(38)
        self.btn_save.setFont(QFont("Segoe UI", 11, QFont.Bold))
        self.btn_save.setStyleSheet(
            "background: #00d4ff; color: #0d1117; border-radius: 5px; padding: 0 20px;"
        )
        self.btn_save.clicked.connect(self._save)
        btn_row.addWidget(self.btn_save)
        btn_row.addStretch()
        layout.addLayout(btn_row)
        layout.addStretch()

    def _save(self):
        self._config.theme = self.theme_combo.currentText()
        self._config.font_size = self.font_spin.value()
        self._config.auto_save_reports = self.auto_save.isChecked()
        self._config.max_concurrent_scans = self.max_scans.value()
        self._config.log_level = self.log_level.currentText()
        self._config.proxy = self.proxy_input.text().strip() or None
        self._config.screenshot_width = self.ss_width.value()
        self._config.screenshot_height = self.ss_height.value()
        self._config.screenshot_format = self.ss_fmt.currentText()
        self._config.save()
        self.settings_changed.emit(self._config)
        QMessageBox.information(self, "Saved", "Settings saved successfully.")

"""
ReconX - Main Application Window
"""
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QHBoxLayout,
    QVBoxLayout, QLabel, QPushButton, QFrame, QStackedWidget,
    QSizePolicy, QStatusBar
)
from PySide6.QtCore import Qt, QSize
from PySide6.QtGui import QFont, QColor, QPalette, QIcon

from gui.dashboard import DashboardPage
from gui.scan_page import ScanPage
from gui.results_page import ResultsPage
from gui.reports_page import ReportsPage
from gui.settings_page import SettingsPage
from core.config import AppConfig
from core.logger import get_logger

logger = get_logger("app")

DARK_STYLE = """
QMainWindow, QWidget {
    background-color: #0d1117;
    color: #c9d1d9;
}
QFrame#SectionFrame {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
}
QFrame#StatCard {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 10px;
}
QGroupBox {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
    margin-top: 8px;
    padding-top: 8px;
    font-weight: bold;
    color: #c9d1d9;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
    color: #00d4ff;
}
QLineEdit, QSpinBox, QComboBox {
    background: #21262d;
    border: 1px solid #30363d;
    border-radius: 5px;
    padding: 5px 8px;
    color: #c9d1d9;
    selection-background-color: #00d4ff44;
}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus {
    border: 1px solid #00d4ff;
}
QPushButton {
    background: #21262d;
    border: 1px solid #30363d;
    border-radius: 5px;
    padding: 6px 14px;
    color: #c9d1d9;
}
QPushButton:hover {
    background: #30363d;
    border-color: #00d4ff;
}
QPushButton:pressed {
    background: #00d4ff22;
}
QPushButton:disabled {
    color: #484f58;
    border-color: #21262d;
}
QProgressBar {
    background: #21262d;
    border: 1px solid #30363d;
    border-radius: 4px;
    text-align: center;
    color: #c9d1d9;
}
QProgressBar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #00d4ff, stop:1 #3fb950);
    border-radius: 3px;
}
QTabWidget::pane {
    border: 1px solid #30363d;
    background: #161b22;
    border-radius: 0 6px 6px 6px;
}
QTabBar::tab {
    background: #21262d;
    color: #8b949e;
    padding: 8px 18px;
    margin-right: 2px;
    border-radius: 5px 5px 0 0;
    border: 1px solid #30363d;
    border-bottom: none;
}
QTabBar::tab:selected {
    background: #161b22;
    color: #00d4ff;
    border-color: #00d4ff;
}
QTabBar::tab:hover {
    color: #c9d1d9;
}
QTableWidget {
    background: #161b22;
    gridline-color: transparent;
    border: none;
    alternate-background-color: #1c2128;
    selection-background-color: #00d4ff22;
}
QTableWidget::item {
    padding: 4px 8px;
    border: none;
    color: #c9d1d9;
}
QTableWidget::item:selected {
    background: #00d4ff22;
    color: #ffffff;
}
QHeaderView::section {
    background: #21262d;
    color: #00d4ff;
    padding: 6px 10px;
    border: none;
    border-right: 1px solid #30363d;
    font-weight: bold;
    font-size: 11px;
}
QScrollBar:vertical {
    background: #0d1117;
    width: 8px;
    border-radius: 4px;
}
QScrollBar::handle:vertical {
    background: #30363d;
    border-radius: 4px;
    min-height: 20px;
}
QScrollBar::handle:vertical:hover {
    background: #00d4ff;
}
QScrollBar:horizontal {
    background: #0d1117;
    height: 8px;
}
QScrollBar::handle:horizontal {
    background: #30363d;
    border-radius: 4px;
}
QCheckBox {
    color: #c9d1d9;
    spacing: 6px;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border: 1px solid #30363d;
    border-radius: 3px;
    background: #21262d;
}
QCheckBox::indicator:checked {
    background: #00d4ff;
    border-color: #00d4ff;
}
QListWidget {
    background: #161b22;
    border: 1px solid #30363d;
    alternate-background-color: #1c2128;
}
QListWidget::item {
    padding: 6px;
    color: #c9d1d9;
}
QListWidget::item:selected {
    background: #00d4ff22;
    color: #00d4ff;
}
QTextEdit {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 5px;
    color: #c9d1d9;
}
QStatusBar {
    background: #161b22;
    color: #8b949e;
    border-top: 1px solid #30363d;
}
QSplitter::handle {
    background: #30363d;
    width: 2px;
}
"""

NAV_ITEMS = [
    ("🏠", "Dashboard"),
    ("🔍", "Scan"),
    ("📊", "Results"),
    ("📄", "Reports"),
    ("⚙", "Settings"),
]


class NavButton(QPushButton):
    def __init__(self, icon: str, label: str, parent=None):
        super().__init__(parent)
        self.setCheckable(True)
        self.setMinimumHeight(50)
        self._icon = icon
        self._label = label
        self.setText(f"  {icon}  {label}")
        self.setFont(QFont("Segoe UI", 11))
        self.setStyleSheet("""
            QPushButton {
                text-align: left;
                padding-left: 12px;
                background: transparent;
                border: none;
                border-radius: 6px;
                color: #8b949e;
            }
            QPushButton:hover {
                background: #21262d;
                color: #c9d1d9;
                border: none;
            }
            QPushButton:checked {
                background: #00d4ff22;
                color: #00d4ff;
                border-left: 3px solid #00d4ff;
                padding-left: 9px;
            }
        """)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self._config = AppConfig.load()
        self._session = None
        self.setWindowTitle("ReconX — Attack Surface Management")
        self.setMinimumSize(1200, 700)
        self.resize(1600, 950)
        self._build_ui()
        self.setStyleSheet(DARK_STYLE)

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(200)
        sidebar.setStyleSheet("QFrame#Sidebar { background: #161b22; border-right: 1px solid #30363d; }")
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(8, 16, 8, 16)
        sidebar_layout.setSpacing(4)

        # Logo
        logo = QLabel("⚡ ReconX")
        logo.setFont(QFont("Segoe UI", 16, QFont.Bold))
        logo.setStyleSheet("color: #00d4ff; padding: 8px 12px 16px 12px;")
        sidebar_layout.addWidget(logo)

        version = QLabel("v1.0.0 — ASM Platform")
        version.setStyleSheet("color: #484f58; font-size: 10px; padding-left: 12px; margin-top: -12px;")
        sidebar_layout.addWidget(version)

        sep = QFrame()
        sep.setFrameShape(QFrame.HLine)
        sep.setStyleSheet("color: #30363d; margin: 4px 0;")
        sidebar_layout.addWidget(sep)

        # Nav buttons
        self._nav_buttons = []
        for icon, label in NAV_ITEMS:
            btn = NavButton(icon, label)
            btn.clicked.connect(lambda checked, l=label: self._navigate(l))
            sidebar_layout.addWidget(btn)
            self._nav_buttons.append((label, btn))

        sidebar_layout.addStretch()

        # Status indicator
        self._status_dot = QLabel("● Idle")
        self._status_dot.setStyleSheet("color: #8b949e; font-size: 11px; padding: 8px 12px;")
        sidebar_layout.addWidget(self._status_dot)

        root.addWidget(sidebar)

        # Page stack
        self._stack = QStackedWidget()
        self.dash_page = DashboardPage()
        self.scan_page = ScanPage()
        self.results_page = ResultsPage()
        self.reports_page = ReportsPage()
        self.settings_page = SettingsPage()

        for page in [self.dash_page, self.scan_page, self.results_page,
                     self.reports_page, self.settings_page]:
            self._stack.addWidget(page)

        root.addWidget(self._stack)

        # Wire signals
        self.scan_page.scan_started.connect(self._on_scan_started)
        self.scan_page.scan_finished.connect(self._on_scan_finished)
        self.settings_page.settings_changed.connect(self._on_settings_changed)

        # Status bar
        self.statusBar().showMessage("Ready")

        # Initial page
        self._navigate("Dashboard")

    def _navigate(self, label: str):
        page_map = {
            "Dashboard": (0, self.dash_page),
            "Scan": (1, self.scan_page),
            "Results": (2, self.results_page),
            "Reports": (3, self.reports_page),
            "Settings": (4, self.settings_page),
        }
        if label in page_map:
            idx, _ = page_map[label]
            self._stack.setCurrentIndex(idx)
            for nav_label, btn in self._nav_buttons:
                btn.setChecked(nav_label == label)
            self.statusBar().showMessage(f"Page: {label}")

    def _on_scan_started(self):
        self._status_dot.setText("● Scanning...")
        self._status_dot.setStyleSheet("color: #d29922; font-size: 11px; padding: 8px 12px;")
        self.statusBar().showMessage("Scan in progress...")

    def _on_scan_finished(self, session):
        self._session = session
        self._status_dot.setText("● Complete")
        self._status_dot.setStyleSheet("color: #3fb950; font-size: 11px; padding: 8px 12px;")
        self.statusBar().showMessage(
            f"Scan complete: {session.stats.get('total_subdomains', 0)} subdomains | "
            f"{session.stats.get('live_hosts', 0)} live"
        )
        self.results_page.load_session(session)
        self.reports_page.set_session(session)
        self.dash_page.update_from_stats(session.stats)
        if self._config.auto_save_reports:
            from core.scheduler import ExportManager
            try:
                em = ExportManager(session)
                em.export_html()
                em.export_json()
            except Exception as e:
                logger.error(f"Auto-save failed: {e}")
        self._navigate("Results")

    def _on_settings_changed(self, config: AppConfig):
        self._config = config


def launch_gui():
    import sys
    app = QApplication(sys.argv)
    app.setApplicationName("ReconX")
    app.setStyle("Fusion")
    window = MainWindow()
    window.show()
    sys.exit(app.exec())

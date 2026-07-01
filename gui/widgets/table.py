"""
ReconX - Results Table Widget
"""
from PySide6.QtWidgets import (
    QTableWidget, QTableWidgetItem, QHeaderView, QAbstractItemView
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont


STATUS_COLORS = {
    "live": "#3fb950",
    "dead": "#f85149",
    "unknown": "#8b949e",
    "warning": "#d29922",
}


class ResultsTable(QTableWidget):
    COLUMNS = [
        "Subdomain", "Status", "Title", "IPs", "Server",
        "Technologies", "CDN", "WAF", "SSL Issues", "Score",
        "Ports", "Takeover", "Sources"
    ]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setColumnCount(len(self.COLUMNS))
        self.setHorizontalHeaderLabels(self.COLUMNS)
        self.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.setAlternatingRowColors(True)
        self.setSortingEnabled(True)
        self.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        for i in range(1, len(self.COLUMNS)):
            self.horizontalHeader().setSectionResizeMode(i, QHeaderView.ResizeToContents)
        self.setFont(QFont("Consolas", 10))
        self.setShowGrid(False)
        self.verticalHeader().setDefaultSectionSize(28)
        self.verticalHeader().hide()

    def populate(self, results: list) -> None:
        self.setSortingEnabled(False)
        self.setRowCount(len(results))
        for row, r in enumerate(results):
            self._set_row(row, r)
        self.setSortingEnabled(True)

    def _item(self, text: str, color: str = None, align=Qt.AlignLeft) -> QTableWidgetItem:
        item = QTableWidgetItem(str(text))
        item.setTextAlignment(align | Qt.AlignVCenter)
        if color:
            item.setForeground(QColor(color))
        return item

    def _set_row(self, row: int, r) -> None:
        status_code = r.http_status or r.https_status or 0
        is_live = r.is_live
        color = STATUS_COLORS["live"] if is_live else STATUS_COLORS["dead"]

        self.setItem(row, 0, self._item(r.subdomain))
        status_text = str(status_code) if status_code else ("Live" if is_live else "Dead")
        self.setItem(row, 1, self._item(status_text, color, Qt.AlignCenter))
        self.setItem(row, 2, self._item(r.title or ""))
        self.setItem(row, 3, self._item(", ".join(r.ip_addresses[:2])))
        self.setItem(row, 4, self._item(r.server or ""))
        self.setItem(row, 5, self._item(", ".join(r.technologies[:3])))
        self.setItem(row, 6, self._item(r.cdn or ""))
        self.setItem(row, 7, self._item(r.waf or "", "#d29922" if r.waf else None))
        ssl_text = "; ".join(r.ssl_issues[:2]) if r.ssl_issues else ""
        self.setItem(row, 8, self._item(ssl_text, "#f85149" if ssl_text else None))
        score_color = "#3fb950" if r.security_score >= 70 else "#d29922" if r.security_score >= 40 else "#f85149"
        self.setItem(row, 9, self._item(str(r.security_score), score_color, Qt.AlignCenter))
        self.setItem(row, 10, self._item(", ".join(str(p) for p in r.open_ports[:5])))
        tk_text = f"⚠ {r.takeover_service}" if r.takeover_vulnerable else ""
        self.setItem(row, 11, self._item(tk_text, "#f85149" if tk_text else None))
        self.setItem(row, 12, self._item(", ".join(r.sources)))

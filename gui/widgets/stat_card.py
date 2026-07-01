"""
ReconX - Stat Card Widget
"""
from PySide6.QtWidgets import QFrame, QVBoxLayout, QLabel
from PySide6.QtCore import Qt
from PySide6.QtGui import QFont


class StatCard(QFrame):
    def __init__(self, label: str, value: str = "0", color: str = "#00d4ff", parent=None):
        super().__init__(parent)
        self._color = color
        self.setObjectName("StatCard")
        self.setFixedHeight(110)
        self.setMinimumWidth(130)
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignCenter)
        layout.setSpacing(4)

        self._value_label = QLabel(value)
        font = QFont("Segoe UI", 28, QFont.Bold)
        self._value_label.setFont(font)
        self._value_label.setAlignment(Qt.AlignCenter)
        self._value_label.setStyleSheet(f"color: {color};")

        self._label = QLabel(label)
        lf = QFont("Segoe UI", 10)
        self._label.setFont(lf)
        self._label.setAlignment(Qt.AlignCenter)
        self._label.setStyleSheet("color: #8b949e;")

        layout.addWidget(self._value_label)
        layout.addWidget(self._label)

    def set_value(self, value):
        self._value_label.setText(str(value))

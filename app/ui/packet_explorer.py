"""Virtualized Packet Explorer: paginated SQLite table model, filtering, navigation, and tree details."""

from __future__ import annotations

from collections import OrderedDict
import sqlite3
from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTableView,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.core.storage import PacketFilterCriteria, SessionDatabase

PAGE_SIZE = 500
MAX_CACHED_PAGES = 16


class VirtualPacketTableModel(QAbstractTableModel):
    """LRU-paged table model capable of scrolling 1M+ SQLite frames in constant RAM."""

    COLUMNS: tuple[str, ...] = (
        "No.",
        "Time (s)",
        "Source IP",
        "Src Port",
        "Destination IP",
        "Dst Port",
        "Protocol",
        "Length",
        "Protocol Information",
    )

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._db: SessionDatabase | None = None
        self._criteria = PacketFilterCriteria()
        self._total_rows = 0
        self._base_epoch: float = 0.0
        self._page_cache: OrderedDict[int, list[sqlite3.Row]] = OrderedDict()

    def bind_database(self, db: SessionDatabase | None) -> None:
        self.beginResetModel()
        self._db = db
        self._page_cache.clear()
        if db is None:
            self._total_rows = 0
            self._base_epoch = 0.0
        else:
            self._base_epoch = db.get_first_timestamp() or 0.0
            self._total_rows = db.get_frame_count(self._criteria)
        self.endResetModel()

    def apply_filter(self, criteria: PacketFilterCriteria) -> int:
        self.beginResetModel()
        self._criteria = criteria
        self._page_cache.clear()
        self._total_rows = self._db.get_frame_count(criteria) if self._db else 0
        self.endResetModel()
        return self._total_rows

    @property
    def criteria(self) -> PacketFilterCriteria:
        return self._criteria

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return self._total_rows

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self.COLUMNS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self.COLUMNS):
                return self.COLUMNS[section]
        return None

    def _get_row_record(self, row_idx: int) -> sqlite3.Row | None:
        if self._db is None or row_idx < 0 or row_idx >= self._total_rows:
            return None
        page_idx = row_idx // PAGE_SIZE
        offset_in_page = row_idx % PAGE_SIZE

        if page_idx in self._page_cache:
            self._page_cache.move_to_end(page_idx)
            page = self._page_cache[page_idx]
        else:
            page = self._db.fetch_frames_page(
                offset=page_idx * PAGE_SIZE,
                limit=PAGE_SIZE,
                criteria=self._criteria,
            )
            self._page_cache[page_idx] = page
            while len(self._page_cache) > MAX_CACHED_PAGES:
                self._page_cache.popitem(last=False)

        if offset_in_page < len(page):
            return page[offset_in_page]
        return None

    def frame_number_at_row(self, row_idx: int) -> int | None:
        rec = self._get_row_record(row_idx)
        return int(rec["frame_no"]) if rec is not None else None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None

        rec = self._get_row_record(index.row())
        if rec is None:
            return None

        col = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0:
                return str(rec["frame_no"])
            if col == 1:
                rel = max(0.0, float(rec["ts_epoch"]) - self._base_epoch)
                return f"{rel:.6f}"
            if col == 2:
                return str(rec["src_ip"])
            if col == 3:
                return str(rec["src_port"]) if rec["src_port"] is not None else "—"
            if col == 4:
                return str(rec["dst_ip"])
            if col == 5:
                return str(rec["dst_port"]) if rec["dst_port"] is not None else "—"
            if col == 6:
                return str(rec["proto"])
            if col == 7:
                return str(rec["length"])
            if col == 8:
                return str(rec["info"])

        if role == Qt.ItemDataRole.BackgroundRole:
            proto = str(rec["proto"]).upper()
            if proto in ("SIP", "SDP") or "SIP" in proto.split("/"):
                return QColor("#e6f4ff")
            if proto in ("RTP", "SRTP"):
                return QColor("#edfdf2")
            if proto == "RTCP":
                return QColor("#fff8c5")
            if proto == "ICMP":
                return QColor("#ffebe9")

        if role == Qt.ItemDataRole.TextAlignmentRole:
            if col in (0, 1, 3, 5, 7):
                return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            return int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)

        return None


class PacketExplorerView(QWidget):
    """Interactive packet table, filter bar, frame navigator, and expandable detail tree."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._db: SessionDatabase | None = None
        self.table_model = VirtualPacketTableModel(self)
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(10)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)

        self.proto_combo = QComboBox()
        self.proto_combo.addItem("All Protocols", "")
        self.proto_combo.setMinimumWidth(120)

        self.ip_input = QLineEdit()
        self.ip_input.setPlaceholderText("IP filter (e.g. 192.0.2.10)")

        self.port_input = QLineEdit()
        self.port_input.setPlaceholderText("Port (e.g. 5060)")
        self.port_input.setMaximumWidth(115)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search Info / Call-ID / Method...")

        self.apply_btn = QPushButton("Apply Filter")
        self.apply_btn.clicked.connect(self.apply_ui_filters)
        self.clear_btn = QPushButton("Reset")
        self.clear_btn.clicked.connect(self.reset_filters)

        self.search_input.returnPressed.connect(self.apply_ui_filters)
        self.ip_input.returnPressed.connect(self.apply_ui_filters)
        self.port_input.returnPressed.connect(self.apply_ui_filters)
        self.proto_combo.currentIndexChanged.connect(self.apply_ui_filters)

        filter_row.addWidget(QLabel("Protocol:"))
        filter_row.addWidget(self.proto_combo)
        filter_row.addWidget(self.ip_input)
        filter_row.addWidget(self.port_input)
        filter_row.addWidget(self.search_input, stretch=1)
        filter_row.addWidget(self.apply_btn)
        filter_row.addWidget(self.clear_btn)
        root.addLayout(filter_row)

        nav_row = QHBoxLayout()
        self.match_count_label = QLabel("Showing 0 packets")
        self.match_count_label.setStyleSheet("font-weight: 600; color: #57606a;")

        self.goto_spin = QSpinBox()
        self.goto_spin.setRange(1, 99_999_999)
        self.goto_spin.setPrefix("Packet #")
        self.goto_btn = QPushButton("Go to Packet")
        self.goto_btn.clicked.connect(self._on_goto_clicked)

        self.first_btn = QPushButton("|< First")
        self.prev_btn = QPushButton("< Prev")
        self.next_btn = QPushButton("Next >")
        self.last_btn = QPushButton("Last >|")

        self.first_btn.clicked.connect(lambda: self._select_row(0))
        self.prev_btn.clicked.connect(lambda: self._step_row(-1))
        self.next_btn.clicked.connect(lambda: self._step_row(1))
        self.last_btn.clicked.connect(lambda: self._select_row(self.table_model.rowCount() - 1))

        nav_row.addWidget(self.match_count_label, stretch=1)
        nav_row.addWidget(self.first_btn)
        nav_row.addWidget(self.prev_btn)
        nav_row.addWidget(self.next_btn)
        nav_row.addWidget(self.last_btn)
        nav_row.addWidget(self.goto_spin)
        nav_row.addWidget(self.goto_btn)
        root.addLayout(nav_row)

        splitter = QSplitter(Qt.Orientation.Vertical)

        self.packet_table = QTableView()
        self.packet_table.setModel(self.table_model)
        self.packet_table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.packet_table.setSelectionMode(QTableView.SelectionMode.SingleSelection)
        self.packet_table.setAlternatingRowColors(False)
        self.packet_table.verticalHeader().setVisible(False)
        self.packet_table.verticalHeader().setDefaultSectionSize(24)

        hdr = self.packet_table.horizontalHeader()
        hdr.setStretchLastSection(True)
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.packet_table.setColumnWidth(0, 75)
        self.packet_table.setColumnWidth(1, 105)
        self.packet_table.setColumnWidth(2, 135)
        self.packet_table.setColumnWidth(3, 75)
        self.packet_table.setColumnWidth(4, 135)
        self.packet_table.setColumnWidth(5, 75)
        self.packet_table.setColumnWidth(6, 85)
        self.packet_table.setColumnWidth(7, 75)

        self.packet_table.selectionModel().currentRowChanged.connect(self._on_row_selected)

        self.details_tree = QTreeWidget()
        self.details_tree.setHeaderLabels(["Protocol Layer / Field", "Decoded Value"])
        self.details_tree.setColumnWidth(0, 320)

        splitter.addWidget(self.packet_table)
        splitter.addWidget(self.details_tree)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        root.addWidget(splitter, stretch=1)

    def bind_session_database(self, db: SessionDatabase | None) -> None:
        self._db = db
        self.proto_combo.blockSignals(True)
        self.proto_combo.clear()
        self.proto_combo.addItem("All Protocols", "")
        if db is not None:
            for proto in db.get_distinct_protocols():
                self.proto_combo.addItem(proto, proto)
        self.proto_combo.blockSignals(False)

        self.details_tree.clear()
        self.table_model.bind_database(db)
        self._update_count_banner()
        if self.table_model.rowCount() > 0:
            self._select_row(0)

    def apply_ui_filters(self) -> int:
        port_txt = self.port_input.text().strip()
        port_val: int | None = None
        if port_txt:
            try:
                port_val = int(port_txt)
            except ValueError:
                QMessageBox.warning(self, "Invalid Port Filter", "Port must be an integer (1–65535).")
                return self.table_model.rowCount()

        criteria = PacketFilterCriteria(
            protocol=str(self.proto_combo.currentData() or ""),
            ip_address=self.ip_input.text(),
            port=port_val,
            search_text=self.search_input.text(),
        )
        matched = self.table_model.apply_filter(criteria)
        self.details_tree.clear()
        self._update_count_banner()
        if matched > 0:
            self._select_row(0)
        return matched

    def reset_filters(self) -> None:
        self.proto_combo.blockSignals(True)
        self.proto_combo.setCurrentIndex(0)
        self.proto_combo.blockSignals(False)
        self.ip_input.clear()
        self.port_input.clear()
        self.search_input.clear()
        self.apply_ui_filters()

    def navigate_to_packet_number(self, frame_no: int) -> bool:
        """Jump directly to a packet number; clears active filter if hidden."""
        if self._db is None:
            return False

        row_idx = self._db.find_row_index_for_frame(frame_no, self.table_model.criteria)
        if row_idx is None:
            row_unfiltered = self._db.find_row_index_for_frame(frame_no, None)
            if row_unfiltered is None:
                return False
            self.reset_filters()
            row_idx = row_unfiltered

        self._select_row(row_idx)
        return True

    def _on_goto_clicked(self) -> None:
        target = int(self.goto_spin.value())
        if not self.navigate_to_packet_number(target):
            QMessageBox.information(
                self,
                "Packet Not Found",
                f"Packet #{target} does not exist in the active capture.",
            )

    def _step_row(self, delta: int) -> None:
        total = self.table_model.rowCount()
        if total == 0:
            return
        cur = self.packet_table.currentIndex().row()
        nxt = max(0, min(total - 1, (0 if cur < 0 else cur) + delta))
        self._select_row(nxt)

    def _select_row(self, row_idx: int) -> None:
        total = self.table_model.rowCount()
        if row_idx < 0 or row_idx >= total:
            return
        model_idx = self.table_model.index(row_idx, 0)
        self.packet_table.selectRow(row_idx)
        self.packet_table.setCurrentIndex(model_idx)
        self.packet_table.scrollTo(model_idx)

    def _on_row_selected(self, current: QModelIndex, _previous: QModelIndex) -> None:
        self.details_tree.clear()
        if not current.isValid() or self._db is None:
            return
        frame_no = self.table_model.frame_number_at_row(current.row())
        if frame_no is None:
            return
        layers = self._db.get_frame_details(frame_no)
        for layer_name, fields in layers.items():
            parent_item = QTreeWidgetItem([str(layer_name), ""])
            if isinstance(fields, dict):
                for key, val in fields.items():
                    parent_item.addChild(QTreeWidgetItem([str(key), str(val)]))
            self.details_tree.addTopLevelItem(parent_item)
            parent_item.setExpanded(True)

    def _update_count_banner(self) -> None:
        shown = self.table_model.rowCount()
        total = self._db.get_frame_count(None) if self._db else 0
        if shown == total:
            self.match_count_banner_text = f"Showing {shown:,} packets"
        else:
            self.match_count_banner_text = f"Showing {shown:,} of {total:,} packets (Filtered)"
        self.match_count_label.setText(self.match_count_banner_text)

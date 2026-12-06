"""SIP Signalling & Interactive Call-Flow Ladder Diagram View (Qt Graphics View)."""

from __future__ import annotations

import json
import sqlite3

from PySide6.QtCore import QRectF, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QPen
from PySide6.QtWidgets import (
    QGraphicsItem,
    QGraphicsLineItem,
    QGraphicsRectItem,
    QGraphicsScene,
    QGraphicsSimpleTextItem,
    QGraphicsView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.core.storage import SessionDatabase


class _LadderMessageItem(QGraphicsItem):
    """Clickable horizontal arrow + label representing one SIP message on the ladder."""

    def __init__(
        self,
        x1: float,
        x2: float,
        y: float,
        label: str,
        sublabel: str,
        color: QColor,
        dashed: bool,
        frame_no: int,
        on_select: callable,
    ) -> None:
        super().__init__()
        self._x1 = x1
        self._x2 = x2
        self._y = y
        self._label = label
        self._sublabel = sublabel
        self._color = color
        self._dashed = dashed
        self.frame_no = frame_no
        self._on_select = on_select
        self._selected = False

        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        left = min(x1, x2)
        width = max(40.0, abs(x2 - x1))
        self._bounds = QRectF(left, y - 22.0, width, 34.0)

    def set_highlighted(self, highlighted: bool) -> None:
        self._selected = highlighted
        self.update()

    def boundingRect(self) -> QRectF:
        return self._bounds

    def paint(self, painter, option, widget=None) -> None:
        painter.save()
        pen_width = 3 if self._selected else 2
        pen = QPen(self._color, pen_width)
        if self._dashed:
            pen.setStyle(Qt.PenStyle.DashLine)
        painter.setPen(pen)
        painter.setBrush(QBrush(self._color))

        painter.drawLine(int(self._x1), int(self._y), int(self._x2), int(self._y))

        direction = 1.0 if self._x2 >= self._x1 else -1.0
        tip_x = self._x2
        base_x = tip_x - (10.0 * direction)
        painter.drawPolygon(
            [
                (tip_x, self._y),
                (base_x, self._y - 5.0),
                (base_x, self._y + 5.0),
            ]
        )

        painter.setPen(QPen(QColor("#1f2328"), 1))
        mid_x = (self._x1 + self._x2) / 2.0
        text_w = max(120.0, abs(self._x2 - self._x1) - 16.0)
        label_rect = QRectF(mid_x - text_w / 2.0, self._y - 21.0, text_w, 16.0)
        painter.drawText(label_rect, int(Qt.AlignmentFlag.AlignCenter), self._label)

        if self._sublabel:
            painter.setPen(QPen(QColor("#57606a"), 1))
            sub_rect = QRectF(mid_x - text_w / 2.0, self._y + 2.0, text_w, 13.0)
            painter.drawText(sub_rect, int(Qt.AlignmentFlag.AlignCenter), self._sublabel)

        painter.restore()

    def mousePressEvent(self, event) -> None:
        super().mousePressEvent(event)
        if callable(self._on_select):
            self._on_select(self.frame_no)


class SipCallsView(QWidget):
    """Master-detail SIP dialog table, interactive Qt Graphics View ladder, and message detail."""

    jump_to_packet_requested = Signal(int)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._db: SessionDatabase | None = None
        self._dialogs: list[sqlite3.Row] = []
        self._messages: list[sqlite3.Row] = []
        self._selected_frame_no: int | None = None
        self._arrow_items: list[_LadderMessageItem] = []
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(10)

        top_hdr = QHBoxLayout()
        title = QLabel("SIP Signalling & Interactive Call-Flow Ladder")
        title.setStyleSheet("font-size: 16px; font-weight: 700; color: #1f2328;")
        self.jump_btn = QPushButton("Jump to Selected Packet in Explorer")
        self.jump_btn.setEnabled(False)
        self.jump_btn.clicked.connect(self._emit_jump_to_packet)
        top_hdr.addWidget(title, stretch=1)
        top_hdr.addWidget(self.jump_btn)
        root.addLayout(top_hdr)

        v_splitter = QSplitter(Qt.Orientation.Vertical)

        self.dialogs_table = QTableWidget(0, 9)
        self.dialogs_table.setHorizontalHeaderLabels(
            [
                "Type",
                "State",
                "Final",
                "Setup (ms)",
                "Retrans",
                "Msgs",
                "Caller",
                "Callee",
                "Call-ID",
            ]
        )
        self.dialogs_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.dialogs_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.dialogs_table.verticalHeader().setVisible(False)
        self.dialogs_table.horizontalHeader().setStretchLastSection(True)
        self.dialogs_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )
        self.dialogs_table.itemSelectionChanged.connect(self._on_dialog_selected)
        v_splitter.addWidget(self.dialogs_table)

        h_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.scene = QGraphicsScene(self)
        self.ladder_view = QGraphicsView(self.scene)
        self.ladder_view.setMinimumHeight(260)
        self.ladder_view.setStyleSheet("background-color: #ffffff; border: 1px solid #d0d7de;")

        self.inspector_text = QTextEdit()
        self.inspector_text.setReadOnly(True)
        self.inspector_text.setPlaceholderText(
            "Select a SIP dialog above and click any arrow on the call-flow ladder to inspect headers, SDP, and packet number."
        )

        h_splitter.addWidget(self.ladder_view)
        h_splitter.addWidget(self.inspector_text)
        h_splitter.setStretchFactor(0, 3)
        h_splitter.setStretchFactor(1, 2)

        v_splitter.addWidget(h_splitter)
        v_splitter.setStretchFactor(0, 2)
        v_splitter.setStretchFactor(1, 3)
        root.addWidget(v_splitter, stretch=1)

    def bind_session_database(self, db: SessionDatabase | None) -> None:
        self._db = db
        self._dialogs = []
        self._messages = []
        self._selected_frame_no = None
        self._arrow_items.clear()
        self.jump_btn.setEnabled(False)
        self.dialogs_table.setRowCount(0)
        self.scene.clear()
        self.inspector_text.clear()

        if db is None:
            return

        self._dialogs = db.fetch_sip_dialogs()
        self.dialogs_table.setRowCount(len(self._dialogs))

        for row_idx, dlg in enumerate(self._dialogs):
            state = str(dlg["state"])
            values = [
                str(dlg["dialog_type"]),
                state,
                str(dlg["final_code"]) if dlg["final_code"] is not None else "—",
                f"{float(dlg['setup_ms']):.1f}" if dlg["setup_ms"] is not None else "—",
                str(dlg["retrans_count"]),
                str(dlg["msg_count"]),
                str(dlg["caller_uri"] or "—"),
                str(dlg["callee_uri"] or "—"),
                str(dlg["call_id"]),
            ]
            row_bg = QColor("#ffffff")
            if state in ("CALL_REJECTED", "CALL_FAILED", "CALL_TIMEOUT", "REGISTER_FAILED", "NO_ACK"):
                row_bg = QColor("#ffebe9")
            elif state in ("ESTABLISHED", "COMPLETED_BYE", "REGISTERED"):
                row_bg = QColor("#edfdf2")

            for col_idx, text in enumerate(values):
                item = QTableWidgetItem(text)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                item.setBackground(row_bg)
                self.dialogs_table.setItem(row_idx, col_idx, item)

        if self._dialogs:
            self.dialogs_table.selectRow(0)

    def _on_dialog_selected(self) -> None:
        selected = self.dialogs_table.selectedIndexes()
        if not selected or self._db is None:
            return
        row_idx = selected[0].row()
        if row_idx < 0 or row_idx >= len(self._dialogs):
            return
        dlg = self._dialogs[row_idx]
        call_id = str(dlg["call_id"])
        self._messages = self._db.fetch_sip_messages_for_call(call_id)
        self._render_ladder(dlg, self._messages)

    def _render_ladder(self, dlg: sqlite3.Row, messages: list[sqlite3.Row]) -> None:
        self.scene.clear()
        self._arrow_items.clear()
        self._selected_frame_no = None
        self.jump_btn.setEnabled(False)

        if not messages:
            return

        endpoints: list[str] = []
        for m in messages:
            s_ep = f"{m['src_ip']}:{m['src_port']}" if m["src_port"] else str(m["src_ip"])
            d_ep = f"{m['dst_ip']}:{m['dst_port']}" if m["dst_port"] else str(m["dst_ip"])
            if s_ep not in endpoints:
                endpoints.append(s_ep)
            if d_ep not in endpoints:
                endpoints.append(d_ep)

        col_spacing = 240.0
        left_margin = 130.0
        top_y = 45.0
        row_step = 48.0
        lifeline_height = max(220.0, top_y + (len(messages) + 1) * row_step)

        ep_x: dict[str, float] = {}
        for idx, ep in enumerate(endpoints):
            x = left_margin + idx * col_spacing
            ep_x[ep] = x

            role = (
                "Caller / UA"
                if idx == 0
                else ("Callee / Peer" if idx == len(endpoints) - 1 else "Proxy / Relay")
            )
            box = QGraphicsRectItem(x - 85.0, 8.0, 170.0, 34.0)
            box.setBrush(QBrush(QColor("#f6f8fa")))
            box.setPen(QPen(QColor("#57606a"), 1.5))
            self.scene.addItem(box)

            lbl = QGraphicsSimpleTextItem(f"{ep} ({role})")
            lbl.setPos(x - 78.0, 17.0)
            self.scene.addItem(lbl)

            line = QGraphicsLineItem(x, 42.0, x, lifeline_height)
            line.setPen(QPen(QColor("#8c959f"), 1.2, Qt.PenStyle.DashLine))
            self.scene.addItem(line)

        base_ts = float(messages[0]["ts_epoch"])
        prev_ts = base_ts

        for idx, msg in enumerate(messages):
            y = top_y + (idx + 1) * row_step
            s_ep = f"{msg['src_ip']}:{msg['src_port']}" if msg["src_port"] else str(msg["src_ip"])
            d_ep = f"{msg['dst_ip']}:{msg['dst_port']}" if msg["dst_port"] else str(msg["dst_ip"])
            x1 = ep_x.get(s_ep, left_margin)
            x2 = ep_x.get(d_ep, left_margin + col_spacing)

            rel_ms = (float(msg["ts_epoch"]) - base_ts) * 1000.0
            step_ms = (float(msg["ts_epoch"]) - prev_ts) * 1000.0
            prev_ts = float(msg["ts_epoch"])

            ts_txt = QGraphicsSimpleTextItem(f"+{rel_ms:.1f}ms (Δ{step_ms:.1f}ms)")
            ts_txt.setPos(8.0, y - 10.0)
            ts_txt.setBrush(QBrush(QColor("#57606a")))
            self.scene.addItem(ts_txt)

            is_retrans = bool(msg["is_retrans"])
            status_code = msg["status_code"]
            method = msg["method"] or "SIP"

            if status_code is not None:
                title_str = f"#{msg['frame_no']} SIP/2.0 {status_code} {msg['reason'] or ''}".strip()
                if status_code >= 400:
                    color = QColor("#cf222e")
                elif status_code >= 200:
                    color = QColor("#1f883d")
                else:
                    color = QColor("#0969da")
            else:
                title_str = f"#{msg['frame_no']} {method}"
                color = (
                    QColor("#0969da")
                    if method in ("INVITE", "REGISTER", "BYE")
                    else QColor("#57606a")
                )

            if is_retrans:
                title_str += " [RETRANS]"
                color = QColor("#bf8700")

            sdp_tag = " [SDP]" if msg["has_sdp"] else ""
            sub_str = f"CSeq {msg['cseq_num'] or '?'} {msg['cseq_method'] or ''}{sdp_tag}".strip()

            item = _LadderMessageItem(
                x1=x1,
                x2=x2,
                y=y,
                label=title_str,
                sublabel=sub_str,
                color=color,
                dashed=is_retrans,
                frame_no=int(msg["frame_no"]),
                on_select=self._select_message_by_frame,
            )
            self.scene.addItem(item)
            self._arrow_items.append(item)

        self.scene.setSceneRect(
            0,
            0,
            max(600.0, left_margin + len(endpoints) * col_spacing + 80.0),
            lifeline_height + 30.0,
        )
        if messages:
            self._select_message_by_frame(int(messages[0]["frame_no"]))

    def _select_message_by_frame(self, frame_no: int) -> None:
        self._selected_frame_no = frame_no
        self.jump_btn.setEnabled(True)
        for arr in self._arrow_items:
            arr.set_highlighted(arr.frame_no == frame_no)

        target = next((m for m in self._messages if int(m["frame_no"]) == frame_no), None)
        if target is None:
            return

        sdp_formatted = "None"
        if target["sdp_json"]:
            try:
                sdp_formatted = json.dumps(json.loads(str(target["sdp_json"])), indent=2)
            except json.JSONDecodeError:
                sdp_formatted = str(target["sdp_json"])

        delay_line = (
            f"Delay / Offset: {target['tx_delay_ms']} ms"
            if target["tx_delay_ms"] is not None
            else "Delay / Offset: N/A"
        )
        details_lines = [
            f"Packet Number: #{target['frame_no']}",
            f"Direction: {target['src_ip']}:{target['src_port'] or ''} -> {target['dst_ip']}:{target['dst_port'] or ''}",
            f"Type: {'Request' if target['is_request'] else 'Response'}",
            f"Method / Status: {target['method'] or target['status_code']} {target['reason'] or ''}",
            f"Request-URI: {target['request_uri'] or 'N/A'}",
            f"Call-ID: {target['call_id']}",
            f"From: {target['from_hdr'] or 'N/A'}",
            f"To: {target['to_hdr'] or 'N/A'}",
            f"CSeq: {target['cseq_num'] or ''} {target['cseq_method'] or ''}",
            f"Via Branch: {target['via_branch'] or 'N/A'}",
            f"Retransmission: {'YES' if target['is_retrans'] else 'No'}",
            delay_line,
            "",
            "--- SDP Summary ---",
            sdp_formatted,
        ]
        self.inspector_text.setPlainText("\n".join(details_lines))

    def _emit_jump_to_packet(self) -> None:
        if self._selected_frame_no is not None:
            self.jump_to_packet_requested.emit(self._selected_frame_no)

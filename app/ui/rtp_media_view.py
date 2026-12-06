"""RTP & RTCP Media Statistics View with PyQtGraph technical charts."""

from __future__ import annotations

import sqlite3

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)
import pyqtgraph as pg

from app.core.storage import SessionDatabase, decompress_json_blob


class RtpMediaView(QWidget):
    """Displays RTP streams, sequence loss/jitter metrics, RTCP reports, and PyQtGraph plots."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._db: SessionDatabase | None = None
        self._streams: list[sqlite3.Row] = []
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(10)

        hdr = QLabel("RTP & RTCP Media Stream Analysis")
        hdr.setStyleSheet("font-size: 16px; font-weight: 700; color: #1f2328;")
        notice = QLabel(
            "Note: SRTP/encrypted media payloads are never decrypted or decoded into audio; "
            "header sequence/timing metrics reflect unencrypted transport metadata only."
        )
        notice.setStyleSheet("color: #57606a; font-size: 12px;")
        root.addWidget(hdr)
        root.addWidget(notice)

        splitter = QSplitter(Qt.Orientation.Vertical)

        self.streams_table = QTableWidget(0, 12)
        self.streams_table.setHorizontalHeaderLabels(
            [
                "Source",
                "Destination",
                "SSRC",
                "Codec / PT",
                "Call-ID",
                "Pkts",
                "Lost",
                "Loss %",
                "OOO / Dup",
                "Mean Jitter (ms)",
                "Max Jitter (ms)",
                "Encryption",
            ]
        )
        self.streams_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.streams_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.streams_table.verticalHeader().setVisible(False)
        self.streams_table.horizontalHeader().setStretchLastSection(True)
        self.streams_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )
        self.streams_table.itemSelectionChanged.connect(self._on_stream_selected)
        splitter.addWidget(self.streams_table)

        tabs = QTabWidget()

        pg.setConfigOption("background", "w")
        pg.setConfigOption("foreground", "k")

        plot_container = QWidget()
        plot_layout = QHBoxLayout(plot_container)

        self.jitter_plot = pg.PlotWidget(title="Smoothed RFC 3550 Jitter (ms)")
        self.jitter_plot.setLabel("left", "Jitter", units="ms")
        self.jitter_plot.setLabel("bottom", "Stream Time", units="s")
        self.jitter_plot.showGrid(x=True, y=True, alpha=0.3)

        self.delta_plot = pg.PlotWidget(title="Inter-Packet Arrival Delta (ms)")
        self.delta_plot.setLabel("left", "Delta", units="ms")
        self.delta_plot.setLabel("bottom", "Stream Time", units="s")
        self.delta_plot.showGrid(x=True, y=True, alpha=0.3)

        plot_layout.addWidget(self.jitter_plot, stretch=1)
        plot_layout.addWidget(self.delta_plot, stretch=1)
        tabs.addTab(plot_container, "Jitter & Arrival Delta Plots")

        self.rtcp_text = QTextEdit()
        self.rtcp_text.setReadOnly(True)
        tabs.addTab(self.rtcp_text, "RTCP Reports")

        splitter.addWidget(tabs)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 3)
        root.addWidget(splitter, stretch=1)

    def bind_session_database(self, db: SessionDatabase | None) -> None:
        self._db = db
        self._streams = []
        self.streams_table.setRowCount(0)
        self.jitter_plot.clear()
        self.delta_plot.clear()
        self.rtcp_text.clear()

        if db is None:
            return

        self._streams = db.fetch_rtp_streams()
        self.streams_table.setRowCount(len(self._streams))

        for idx, st in enumerate(self._streams):
            loss_pct = float(st["loss_pct"])
            max_j = st["max_jitter_ms"]
            is_enc = bool(st["is_srtp_suspected"])

            row_bg = QColor("#ffffff")
            if loss_pct > 1.0 or (max_j is not None and float(max_j) > 30.0):
                row_bg = QColor("#ffebe9")
            elif is_enc:
                row_bg = QColor("#fff8c5")

            ssrc_int = int(st["ssrc"])
            vals = [
                f"{st['src_ip']}:{st['src_port']}",
                f"{st['dst_ip']}:{st['dst_port']}",
                f"0x{ssrc_int:08X}",
                f"{st['codec_name']} (PT {st['payload_type']})",
                str(st["call_id"] or "Unmatched"),
                str(st["pkt_count"]),
                str(st["loss_count"]),
                f"{loss_pct:.2f}%",
                f"{st['ooo_count']} / {st['dup_count']}",
                f"{float(st['mean_jitter_ms']):.2f}" if st["mean_jitter_ms"] is not None else "N/A",
                f"{float(st['max_jitter_ms']):.2f}" if st["max_jitter_ms"] is not None else "N/A",
                "SRTP (No Audio Decode)" if is_enc else "RTP (Cleartext Header)",
            ]
            for col, text in enumerate(vals):
                item = QTableWidgetItem(text)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                item.setBackground(row_bg)
                self.streams_table.setItem(idx, col, item)

        rtcp_rows = db.fetch_rtcp_reports()
        if rtcp_rows:
            lines = [
                f"Frame #{r['frame_no']} | PT={r['pt_type']} | "
                f"Reported SSRC={hex(int(r['reported_ssrc'])) if r['reported_ssrc'] is not None else 'N/A'} | "
                f"FracLost={r['fraction_lost'] if r['fraction_lost'] is not None else 'N/A'} | "
                f"CumLost={r['cum_lost'] if r['cum_lost'] is not None else 'N/A'} | "
                f"Jitter={r['jitter'] if r['jitter'] is not None else 'N/A'}"
                for r in rtcp_rows
            ]
            self.rtcp_text.setPlainText("\n".join(lines))
        else:
            self.rtcp_text.setPlainText("No RTCP sender or receiver reports observed in capture.")

        if self._streams:
            self.streams_table.selectRow(0)

    def _on_stream_selected(self) -> None:
        self.jitter_plot.clear()
        self.delta_plot.clear()
        selected = self.streams_table.selectedIndexes()
        if not selected:
            return
        row_idx = selected[0].row()
        if row_idx < 0 or row_idx >= len(self._streams):
            return

        st = self._streams[row_idx]
        series = decompress_json_blob(st["timeseries_zlib"])
        if not isinstance(series, dict):
            return

        t_vals = series.get("t") or []
        j_vals = series.get("jitter_ms") or []
        d_vals = series.get("delta_ms") or []

        if t_vals and j_vals:
            self.jitter_plot.plot(
                t_vals,
                j_vals,
                pen=pg.mkPen(color="#cf222e", width=2),
            )
        if t_vals and d_vals:
            self.delta_plot.plot(
                t_vals,
                d_vals,
                pen=pg.mkPen(color="#0969da", width=2),
            )

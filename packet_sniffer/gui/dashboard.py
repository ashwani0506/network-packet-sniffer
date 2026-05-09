"""Tkinter dashboard for the Network Packet Sniffer."""

from __future__ import annotations

import csv
import queue
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Iterable

from sniffer.packet_parser import PacketRecord
from sniffer.packet_sniffer import PacketSniffer


class PacketSnifferDashboard(tk.Tk):
    """Professional beginner-friendly GUI for live packet capture."""

    COLUMNS = ("timestamp", "source", "destination", "protocol", "length")

    def __init__(self) -> None:
        super().__init__()
        self.title("Network Packet Sniffer")
        self.geometry("1120x680")
        self.minsize(880, 520)

        self.packet_queue: queue.Queue[PacketRecord] = queue.Queue()
        self.status_queue: queue.Queue[str] = queue.Queue()
        self.error_queue: queue.Queue[str] = queue.Queue()
        self.records: list[PacketRecord] = []
        self.logs_dir = Path(__file__).resolve().parents[1] / "logs"
        self.logs_dir.mkdir(exist_ok=True)
        self.filtered_protocol = tk.StringVar(value="All")
        self.theme_mode = tk.StringVar(value="Dark")
        self.packet_count = tk.IntVar(value=0)
        self.capture_state = tk.StringVar(value="Ready")

        self.sniffer = PacketSniffer(
            packet_callback=self.packet_queue.put,
            error_callback=self.error_queue.put,
            status_callback=self.status_queue.put,
        )

        self._configure_style()
        self._build_layout()
        self._apply_theme()
        self._schedule_queue_processing()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _configure_style(self) -> None:
        self.style = ttk.Style(self)
        self.style.theme_use("clam")

    def _build_layout(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)

        header = ttk.Frame(self, padding=(18, 14))
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(0, weight=1)

        ttk.Label(header, text="Network Packet Sniffer", style="Title.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        ttk.Label(
            header,
            text="Real-time defensive packet visibility for TCP, UDP, and ICMP traffic",
            style="Subtitle.TLabel",
        ).grid(row=1, column=0, sticky="w", pady=(4, 0))

        counter = ttk.Frame(header)
        counter.grid(row=0, column=1, rowspan=2, sticky="e")
        ttk.Label(counter, text="Packets", style="MetricLabel.TLabel").grid(row=0, column=0)
        ttk.Label(counter, textvariable=self.packet_count, style="MetricValue.TLabel").grid(
            row=1, column=0
        )

        main = ttk.Frame(self, padding=(18, 0, 18, 12))
        main.grid(row=1, column=0, sticky="nsew")
        main.columnconfigure(0, weight=1)
        main.rowconfigure(1, weight=1)

        toolbar = ttk.Frame(main)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        toolbar.columnconfigure(7, weight=1)

        ttk.Button(toolbar, text="Start Capture", command=self._start_capture).grid(
            row=0, column=0, padx=(0, 8)
        )
        ttk.Button(toolbar, text="Stop Capture", command=self._stop_capture).grid(
            row=0, column=1, padx=(0, 8)
        )
        ttk.Button(toolbar, text="Clear Logs", command=self._clear_logs).grid(
            row=0, column=2, padx=(0, 14)
        )

        ttk.Label(toolbar, text="Protocol").grid(row=0, column=3, padx=(0, 6))
        protocol_filter = ttk.Combobox(
            toolbar,
            textvariable=self.filtered_protocol,
            values=("All", "TCP", "UDP", "ICMP"),
            width=10,
            state="readonly",
        )
        protocol_filter.grid(row=0, column=4, padx=(0, 14))
        protocol_filter.bind("<<ComboboxSelected>>", lambda _: self._refresh_table())

        ttk.Button(toolbar, text="Save TXT", command=lambda: self._save_logs("txt")).grid(
            row=0, column=5, padx=(0, 8)
        )
        ttk.Button(toolbar, text="Save CSV", command=lambda: self._save_logs("csv")).grid(
            row=0, column=6, padx=(0, 14)
        )

        ttk.Checkbutton(
            toolbar,
            text="Dark mode",
            variable=self.theme_mode,
            onvalue="Dark",
            offvalue="Light",
            command=self._apply_theme,
        ).grid(row=0, column=8, sticky="e")

        table_frame = ttk.Frame(main)
        table_frame.grid(row=1, column=0, sticky="nsew")
        table_frame.columnconfigure(0, weight=1)
        table_frame.rowconfigure(0, weight=1)

        self.packet_table = ttk.Treeview(
            table_frame,
            columns=self.COLUMNS,
            show="headings",
            selectmode="browse",
        )
        headings = {
            "timestamp": "Timestamp",
            "source": "Source IP",
            "destination": "Destination IP",
            "protocol": "Protocol",
            "length": "Length",
        }
        widths = {
            "timestamp": 180,
            "source": 190,
            "destination": 190,
            "protocol": 110,
            "length": 90,
        }
        for column in self.COLUMNS:
            self.packet_table.heading(column, text=headings[column])
            self.packet_table.column(column, width=widths[column], anchor="center")

        y_scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.packet_table.yview)
        x_scroll = ttk.Scrollbar(table_frame, orient="horizontal", command=self.packet_table.xview)
        self.packet_table.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)
        self.packet_table.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")

        status_bar = ttk.Frame(self, padding=(18, 8))
        status_bar.grid(row=2, column=0, sticky="ew")
        status_bar.columnconfigure(1, weight=1)
        ttk.Label(status_bar, text="Status:").grid(row=0, column=0, sticky="w")
        ttk.Label(status_bar, textvariable=self.capture_state).grid(
            row=0, column=1, sticky="w", padx=(6, 0)
        )

    def _apply_theme(self) -> None:
        dark = self.theme_mode.get() == "Dark"
        palette = {
            "bg": "#101820" if dark else "#f4f7fb",
            "panel": "#17212b" if dark else "#ffffff",
            "text": "#e8eef5" if dark else "#1f2937",
            "muted": "#9fb0c3" if dark else "#5d6b7a",
            "accent": "#22c55e" if dark else "#0f766e",
            "table": "#0f1720" if dark else "#ffffff",
            "table_alt": "#162331" if dark else "#edf2f7",
            "select": "#1d4ed8" if dark else "#bfdbfe",
        }

        self.configure(bg=palette["bg"])
        self.style.configure("TFrame", background=palette["bg"])
        self.style.configure("TLabel", background=palette["bg"], foreground=palette["text"])
        self.style.configure(
            "Title.TLabel",
            font=("Segoe UI", 20, "bold"),
            foreground=palette["text"],
            background=palette["bg"],
        )
        self.style.configure(
            "Subtitle.TLabel",
            font=("Segoe UI", 10),
            foreground=palette["muted"],
            background=palette["bg"],
        )
        self.style.configure(
            "MetricLabel.TLabel",
            font=("Segoe UI", 9),
            foreground=palette["muted"],
            background=palette["bg"],
        )
        self.style.configure(
            "MetricValue.TLabel",
            font=("Segoe UI", 22, "bold"),
            foreground=palette["accent"],
            background=palette["bg"],
        )
        self.style.configure("TButton", padding=(12, 7), font=("Segoe UI", 10))
        self.style.configure("TCheckbutton", background=palette["bg"], foreground=palette["text"])
        self.style.configure("TCombobox", fieldbackground=palette["panel"])
        self.style.configure(
            "Treeview",
            background=palette["table"],
            fieldbackground=palette["table"],
            foreground=palette["text"],
            rowheight=28,
            borderwidth=0,
            font=("Segoe UI", 10),
        )
        self.style.configure(
            "Treeview.Heading",
            background=palette["panel"],
            foreground=palette["text"],
            font=("Segoe UI", 10, "bold"),
            padding=(8, 8),
        )
        self.style.map("Treeview", background=[("selected", palette["select"])])
        if hasattr(self, "packet_table"):
            self.packet_table.tag_configure("odd", background=palette["table"])
            self.packet_table.tag_configure("even", background=palette["table_alt"])

    def _start_capture(self) -> None:
        self.sniffer.start()

    def _stop_capture(self) -> None:
        self.sniffer.stop()

    def _clear_logs(self) -> None:
        self.records.clear()
        self.packet_count.set(0)
        self._refresh_table()
        self.capture_state.set("Logs cleared.")

    def _save_logs(self, file_type: str) -> None:
        if not self.records:
            messagebox.showinfo("No logs", "There are no packets to export yet.")
            return

        default_name = f"packet_logs.{file_type}"
        filetypes = (
            [("CSV files", "*.csv")] if file_type == "csv" else [("Text files", "*.txt")]
        )
        file_path = filedialog.asksaveasfilename(
            title="Save packet logs",
            defaultextension=f".{file_type}",
            initialfile=default_name,
            initialdir=str(self.logs_dir),
            filetypes=filetypes + [("All files", "*.*")],
        )
        if not file_path:
            return

        try:
            if file_type == "csv":
                self._write_csv(Path(file_path), self.records)
            else:
                self._write_txt(Path(file_path), self.records)
            self.capture_state.set(f"Logs saved to {file_path}")
        except OSError as exc:
            messagebox.showerror("Save failed", f"Could not save logs: {exc}")

    def _write_csv(self, path: Path, records: Iterable[PacketRecord]) -> None:
        with path.open("w", newline="", encoding="utf-8") as csv_file:
            writer = csv.writer(csv_file)
            writer.writerow(["Timestamp", "Source IP", "Destination IP", "Protocol", "Length"])
            for record in records:
                writer.writerow(record.as_row())

    def _write_txt(self, path: Path, records: Iterable[PacketRecord]) -> None:
        with path.open("w", encoding="utf-8") as text_file:
            text_file.write("Network Packet Sniffer Logs\n")
            text_file.write("=" * 72 + "\n")
            for record in records:
                text_file.write(
                    f"{record.timestamp} | {record.source_ip} -> {record.destination_ip} "
                    f"| {record.protocol} | {record.length} bytes\n"
                )

    def _schedule_queue_processing(self) -> None:
        self._process_queues()
        self.after(200, self._schedule_queue_processing)

    def _process_queues(self) -> None:
        while not self.packet_queue.empty():
            record = self.packet_queue.get()
            self.records.append(record)
            self.packet_count.set(len(self.records))
            if self._record_matches_filter(record):
                self._insert_record(record, len(self.records))

        while not self.status_queue.empty():
            self.capture_state.set(self.status_queue.get())

        while not self.error_queue.empty():
            error = self.error_queue.get()
            self.capture_state.set("Capture error.")
            messagebox.showerror("Packet capture error", error)

    def _refresh_table(self) -> None:
        for item in self.packet_table.get_children():
            self.packet_table.delete(item)

        for index, record in enumerate(self.records, start=1):
            if self._record_matches_filter(record):
                self._insert_record(record, index)

    def _insert_record(self, record: PacketRecord, index: int) -> None:
        tag = "even" if index % 2 == 0 else "odd"
        self.packet_table.insert("", "end", values=record.as_row(), tags=(tag,))
        self.packet_table.yview_moveto(1)

    def _record_matches_filter(self, record: PacketRecord) -> bool:
        selected = self.filtered_protocol.get()
        return selected == "All" or record.protocol == selected

    def _on_close(self) -> None:
        if self.sniffer.is_running:
            self.sniffer.stop()
        self.destroy()

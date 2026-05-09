"""Threaded packet capture service built on Scapy."""

from __future__ import annotations

import threading
from typing import Callable, Optional

from scapy.all import conf, sniff

from sniffer.packet_parser import PacketParser, PacketRecord

PacketCallback = Callable[[PacketRecord], None]
ErrorCallback = Callable[[str], None]
StatusCallback = Callable[[str], None]


class PacketSniffer:
    """Capture packets in a background thread and report parsed records."""

    def __init__(
        self,
        packet_callback: PacketCallback,
        error_callback: Optional[ErrorCallback] = None,
        status_callback: Optional[StatusCallback] = None,
    ) -> None:
        self.packet_callback = packet_callback
        self.error_callback = error_callback
        self.status_callback = status_callback
        self._capture_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._is_running = False

    @property
    def is_running(self) -> bool:
        """Return True while the sniffer thread is active."""
        return self._is_running

    def start(self) -> None:
        """Start live packet capture in a daemon thread."""
        if self._is_running:
            self._notify_status("Capture is already running.")
            return

        self._stop_event.clear()
        self._capture_thread = threading.Thread(
            target=self._capture_loop,
            name="PacketSnifferThread",
            daemon=True,
        )
        self._is_running = True
        self._capture_thread.start()
        self._notify_status("Capture started.")

    def stop(self) -> None:
        """Request capture to stop."""
        if not self._is_running:
            self._notify_status("Capture is not running.")
            return

        self._stop_event.set()
        self._notify_status("Stopping capture...")

    def _capture_loop(self) -> None:
        """Run Scapy sniffing until the stop event is set."""
        try:
            # Windows systems usually need Npcap installed. Scapy will raise a
            # helpful exception if the capture driver is unavailable.
            conf.sniff_promisc = False
            while not self._stop_event.is_set():
                sniff(
                    prn=self._handle_packet,
                    store=False,
                    timeout=1,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
        except PermissionError:
            self._notify_error(
                "Permission denied. Run the app as Administrator and make sure Npcap is installed."
            )
        except OSError as exc:
            self._notify_error(
                "Packet capture failed. On Windows, install Npcap and run as Administrator. "
                f"Details: {exc}"
            )
        except Exception as exc:  # Scapy may raise platform-specific exceptions.
            error_text = str(exc)
            if "winpcap is not installed" in error_text.lower() or "layer 2" in error_text.lower():
                self._notify_error(
                    "Npcap is required for live packet capture on Windows. Install Npcap, "
                    "enable WinPcap API-compatible mode during setup, then restart this app "
                    "from an Administrator PowerShell window."
                )
            else:
                self._notify_error(f"Unexpected capture error: {exc}")
        finally:
            self._is_running = False
            self._stop_event.set()
            self._notify_status("Capture stopped.")

    def _handle_packet(self, packet) -> None:
        """Parse a Scapy packet and send supported records to the GUI."""
        record = PacketParser.parse(packet)
        if record is not None:
            self.packet_callback(record)

    def _notify_error(self, message: str) -> None:
        if self.error_callback is not None:
            self.error_callback(message)

    def _notify_status(self, message: str) -> None:
        if self.status_callback is not None:
            self.status_callback(message)

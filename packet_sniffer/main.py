"""Application entry point for the Network Packet Sniffer."""

from gui.dashboard import PacketSnifferDashboard


def main() -> None:
    """Launch the Tkinter dashboard."""
    app = PacketSnifferDashboard()
    app.mainloop()


if __name__ == "__main__":
    main()

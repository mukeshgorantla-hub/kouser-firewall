
import sys

from PySide6.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QFrame,
    QStackedWidget,
    QGridLayout,
)

from PySide6.QtCore import Qt, QTimer

from app.monitoring.network_monitor import (
    NetworkMonitor,
    format_speed,
)


# =====================================================
# KOUSER FIREWALL - COLOUR DESIGN SYSTEM
# =====================================================

COLORS = {
    "background": "#080B12",
    "sidebar": "#101827",
    "card": "#172438",
    "card_alt": "#1C2B40",
    "primary_blue": "#1677FF",
    "electric_blue": "#35B6FF",
    "safe_green": "#20C77A",
    "warning": "#F5B942",
    "danger": "#E53945",
    "white": "#FFFFFF",
    "muted": "#A5B1C2",
    "border": "#26364D",
    "hover": "#1C3452",
}


# =====================================================
# REUSABLE DASHBOARD CARD
# =====================================================

class StatusCard(QFrame):

    def __init__(self, title, value, description, accent):
        super().__init__()

        self.setObjectName("statusCard")
        self.setMinimumHeight(135)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 15, 16, 15)
        layout.setSpacing(9)

        title_label = QLabel(title)
        title_label.setObjectName("cardTitle")

        self.value_label = QLabel(value)
        self.value_label.setObjectName("cardValue")
        self.value_label.setStyleSheet(f"color: {accent};")

        self.description_label = QLabel(description)
        self.description_label.setObjectName("muted")
        self.description_label.setWordWrap(True)

        layout.addWidget(title_label)
        layout.addWidget(self.value_label)
        layout.addWidget(self.description_label)
        layout.addStretch()

    def update_value(self, value):
        self.value_label.setText(value)

    def update_description(self, description):
        self.description_label.setText(description)


# =====================================================
# MAIN APPLICATION
# =====================================================

class KouserFirewall(QMainWindow):

    def __init__(self):
        super().__init__()

        self.setWindowTitle(
            "KOUSER FIREWALL | Security Management"
        )

        self.resize(1250, 780)
        self.setMinimumSize(950, 620)

        self.pages = [
            "Dashboard",
            "Network Monitor",
            "Firewall Rules",
            "Threat Detection",
            "Activity Logs",
            "Settings",
        ]

        self.nav_buttons = []

        # Initialize network monitoring
        self.network_monitor = NetworkMonitor()

        self.apply_theme()
        self.create_interface()

        # Refresh network statistics every second
        self.network_timer = QTimer(self)
        self.network_timer.timeout.connect(
            self.update_network_stats
        )
        self.network_timer.start(1000)

        # Show initial statistics
        self.update_network_stats()

    # =================================================
    # GLOBAL THEME
    # =================================================

    def apply_theme(self):

        self.setStyleSheet(f"""

            QMainWindow {{
                background-color: {COLORS["background"]};
            }}

            QWidget {{
                color: {COLORS["white"]};
                font-family: "Segoe UI";
                font-size: 13px;
            }}

            QWidget#sidebar {{
                background-color: {COLORS["sidebar"]};
                border-right: 1px solid {COLORS["border"]};
            }}

            QLabel#brand {{
                color: {COLORS["electric_blue"]};
                font-size: 27px;
                font-weight: bold;
            }}

            QLabel#brandSubtitle {{
                color: {COLORS["muted"]};
                font-size: 10px;
            }}

            QLabel#pageTitle {{
                color: {COLORS["electric_blue"]};
                font-size: 23px;
                font-weight: bold;
            }}

            QLabel#muted {{
                color: {COLORS["muted"]};
                font-size: 12px;
            }}

            QLabel#cardTitle {{
                color: {COLORS["muted"]};
                font-size: 12px;
                font-weight: bold;
            }}

            QLabel#cardValue {{
                font-size: 23px;
                font-weight: bold;
            }}

            QFrame#statusCard {{
                background-color: {COLORS["card"]};
                border: 1px solid {COLORS["border"]};
                border-radius: 11px;
            }}

            QFrame#panel {{
                background-color: {COLORS["card"]};
                border: 1px solid {COLORS["border"]};
                border-radius: 11px;
            }}

            QPushButton#navButton {{
                background-color: transparent;
                color: {COLORS["muted"]};
                border: none;
                border-radius: 7px;
                padding: 13px;
                text-align: left;
            }}

            QPushButton#navButton:hover {{
                background-color: {COLORS["hover"]};
                color: {COLORS["electric_blue"]};
            }}

            QPushButton#navActive {{
                background-color: {COLORS["primary_blue"]};
                color: {COLORS["white"]};
                border-radius: 7px;
                padding: 13px;
                text-align: left;
                font-weight: bold;
            }}

        """)

    # =================================================
    # MAIN INTERFACE
    # =================================================

    def create_interface(self):

        root = QWidget()

        main_layout = QHBoxLayout(root)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        sidebar = self.create_sidebar()
        content = self.create_content()

        main_layout.addWidget(sidebar)
        main_layout.addWidget(content, 1)

        self.setCentralWidget(root)

    # =================================================
    # SIDEBAR
    # =================================================

    def create_sidebar(self):

        sidebar = QWidget()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(235)

        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(18, 25, 18, 20)
        layout.setSpacing(8)

        brand = QLabel("KOUSER")
        brand.setObjectName("brand")

        subtitle = QLabel("F I R E W A L L")
        subtitle.setObjectName("brandSubtitle")

        layout.addWidget(brand)
        layout.addWidget(subtitle)
        layout.addSpacing(35)

        for index, name in enumerate(self.pages):

            button = QPushButton("   " + name)
            button.setObjectName("navButton")

            button.clicked.connect(
                lambda checked=False, i=index:
                self.change_page(i)
            )

            self.nav_buttons.append(button)
            layout.addWidget(button)

        layout.addStretch()

        footer = QLabel(
            "KOUSER FIREWALL\n"
            "Version 0.3.0\n"
            "Development Build"
        )

        footer.setObjectName("muted")
        layout.addWidget(footer)

        return sidebar

    # =================================================
    # CONTENT AREA
    # =================================================

    def create_content(self):

        content = QWidget()

        layout = QVBoxLayout(content)
        layout.setContentsMargins(30, 25, 30, 25)
        layout.setSpacing(12)

        header = QLabel(
            "WINDOWS SECURITY MANAGEMENT SYSTEM"
        )
        header.setObjectName("muted")

        self.page_title = QLabel("Security Dashboard")
        self.page_title.setObjectName("pageTitle")

        layout.addWidget(header)
        layout.addWidget(self.page_title)
        layout.addSpacing(15)

        self.stack = QStackedWidget()

        self.stack.addWidget(self.create_dashboard())
        self.stack.addWidget(self.create_network_page())

        for name in self.pages[2:]:
            self.stack.addWidget(
                self.create_placeholder_page(name)
            )

        layout.addWidget(self.stack, 1)

        self.change_page(0)

        return content

    # =================================================
    # DASHBOARD
    # =================================================

    def create_dashboard(self):

        page = QWidget()

        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(15)

        welcome = QLabel(
            "Welcome to KOUSER FIREWALL"
        )

        welcome.setStyleSheet("""
            font-size: 23px;
            font-weight: bold;
            color: #FFFFFF;
        """)

        description = QLabel(
            "Your security monitoring command center"
        )
        description.setObjectName("muted")

        layout.addWidget(welcome)
        layout.addWidget(description)

        # LIVE NETWORK AND SECURITY CARDS

        cards_layout = QHBoxLayout()
        cards_layout.setSpacing(10)

        self.firewall_card = StatusCard(
            "FIREWALL STATUS",
            "Pending",
            "Integration not configured",
            COLORS["warning"],
        )

        self.download_card = StatusCard(
            "DOWNLOAD SPEED",
            "0 B/s",
            "Incoming network data",
            COLORS["electric_blue"],
        )

        self.upload_card = StatusCard(
            "UPLOAD SPEED",
            "0 B/s",
            "Outgoing network data",
            COLORS["safe_green"],
        )

        self.threat_card = StatusCard(
            "THREAT ALERTS",
            "0",
            "Detection not implemented",
            COLORS["warning"],
        )

        cards_layout.addWidget(self.firewall_card)
        cards_layout.addWidget(self.download_card)
        cards_layout.addWidget(self.upload_card)
        cards_layout.addWidget(self.threat_card)

        layout.addLayout(cards_layout)

        # NETWORK SUMMARY

        network_title = QLabel("NETWORK SUMMARY")
        network_title.setStyleSheet(
            f"color: {COLORS['electric_blue']};"
            "font-size: 17px;"
            "font-weight: bold;"
        )

        layout.addWidget(network_title)

        network_panel = QFrame()
        network_panel.setObjectName("panel")

        network_layout = QVBoxLayout(network_panel)
        network_layout.setContentsMargins(20, 18, 20, 18)
        network_layout.setSpacing(12)

        self.dashboard_received = QLabel(
            "Total data received: Reading..."
        )

        self.dashboard_sent = QLabel(
            "Total data sent: Reading..."
        )

        self.dashboard_packets = QLabel(
            "Network packets: Reading..."
        )

        for label in (
            self.dashboard_received,
            self.dashboard_sent,
            self.dashboard_packets,
        ):
            label.setObjectName("muted")
            network_layout.addWidget(label)

        layout.addWidget(network_panel)

        # SECURITY STATUS

        security_title = QLabel("SECURITY OVERVIEW")
        security_title.setStyleSheet(
            f"color: {COLORS['electric_blue']};"
            "font-size: 17px;"
            "font-weight: bold;"
        )

        layout.addWidget(security_title)

        security_panel = QFrame()
        security_panel.setObjectName("panel")

        security_layout = QVBoxLayout(security_panel)
        security_layout.setContentsMargins(20, 15, 20, 15)
        security_layout.setSpacing(10)

        messages = [
            "Application initialized successfully.",
            "Python environment: Ready.",
            "Network monitoring: Active.",
            "Firewall integration: Pending.",
            "Threat detection: Not implemented yet.",
        ]

        for message in messages:

            label = QLabel("•  " + message)
            label.setObjectName("muted")
            security_layout.addWidget(label)

        layout.addWidget(security_panel)

        layout.addStretch()

        return page

    # =================================================
    # NETWORK MONITOR PAGE
    # =================================================

    def create_network_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(15)

        heading = QLabel("LIVE NETWORK MONITOR")
        heading.setStyleSheet(
            f"color: {COLORS['electric_blue']};"
            "font-size: 20px;"
            "font-weight: bold;"
        )

        description = QLabel(
            "Live network statistics collected from Windows."
        )
        description.setObjectName("muted")

        layout.addWidget(heading)
        layout.addWidget(description)

        grid = QGridLayout()
        grid.setSpacing(12)

        self.monitor_download = StatusCard(
            "DOWNLOAD SPEED",
            "0 B/s",
            "Incoming data per second",
            COLORS["electric_blue"],
        )

        self.monitor_upload = StatusCard(
            "UPLOAD SPEED",
            "0 B/s",
            "Outgoing data per second",
            COLORS["safe_green"],
        )

        self.monitor_received = StatusCard(
            "TOTAL RECEIVED",
            "0 bytes",
            "Data received since system counters started",
            COLORS["electric_blue"],
        )

        self.monitor_sent = StatusCard(
            "TOTAL SENT",
            "0 bytes",
            "Data sent since system counters started",
            COLORS["safe_green"],
        )

        grid.addWidget(self.monitor_download, 0, 0)
        grid.addWidget(self.monitor_upload, 0, 1)
        grid.addWidget(self.monitor_received, 1, 0)
        grid.addWidget(self.monitor_sent, 1, 1)

        layout.addLayout(grid)

        packet_panel = QFrame()
        packet_panel.setObjectName("panel")

        packet_layout = QVBoxLayout(packet_panel)
        packet_layout.setContentsMargins(20, 18, 20, 18)
        packet_layout.setSpacing(12)

        packet_title = QLabel("PACKET STATISTICS")
        packet_title.setStyleSheet(
            f"color: {COLORS['electric_blue']};"
            "font-size: 16px;"
            "font-weight: bold;"
        )

        self.monitor_packets_in = QLabel(
            "Incoming packets: Reading..."
        )

        self.monitor_packets_out = QLabel(
            "Outgoing packets: Reading..."
        )

        self.monitor_errors = QLabel(
            "Network errors: Reading..."
        )

        self.monitor_drops = QLabel(
            "Dropped packets: Reading..."
        )

        packet_layout.addWidget(packet_title)

        for label in (
            self.monitor_packets_in,
            self.monitor_packets_out,
            self.monitor_errors,
            self.monitor_drops,
        ):
            label.setObjectName("muted")
            packet_layout.addWidget(label)

        layout.addWidget(packet_panel)

        note = QLabel(
            "Monitoring only: KOUSER FIREWALL is currently "
            "reading network statistics. No connections "
            "are being blocked."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)

        layout.addWidget(note)
        layout.addStretch()

        return page

    # =================================================
    # UPDATE NETWORK STATISTICS
    # =================================================

    def update_network_stats(self):

        try:
            stats = self.network_monitor.get_network_stats()

            download = format_speed(
                stats["download_speed"]
            )

            upload = format_speed(
                stats["upload_speed"]
            )

            received = stats["total_received"]
            sent = stats["total_sent"]

            packets_in = stats["packets_received"]
            packets_out = stats["packets_sent"]

            # Dashboard cards

            self.download_card.update_value(download)
            self.upload_card.update_value(upload)

            self.download_card.update_description(
                "Incoming network data per second"
            )

            self.upload_card.update_description(
                "Outgoing network data per second"
            )

            # Dashboard summary

            self.dashboard_received.setText(
                f"Total data received: {received:,} bytes"
            )

            self.dashboard_sent.setText(
                f"Total data sent: {sent:,} bytes"
            )

            self.dashboard_packets.setText(
                f"Incoming packets: {packets_in:,}   |   "
                f"Outgoing packets: {packets_out:,}"
            )

            # Dedicated network monitor page

            self.monitor_download.update_value(download)
            self.monitor_upload.update_value(upload)

            self.monitor_received.update_value(
                f"{received:,} bytes"
            )

            self.monitor_sent.update_value(
                f"{sent:,} bytes"
            )

            self.monitor_packets_in.setText(
                f"Incoming packets: {packets_in:,}"
            )

            self.monitor_packets_out.setText(
                f"Outgoing packets: {packets_out:,}"
            )

            errors = (
                stats["errors_in"] +
                stats["errors_out"]
            )

            drops = (
                stats["drops_in"] +
                stats["drops_out"]
            )

            self.monitor_errors.setText(
                f"Network errors: {errors:,}"
            )

            self.monitor_drops.setText(
                f"Dropped packets: {drops:,}"
            )

        except Exception as error:

            print("Network monitoring error:", error)

            self.download_card.update_value("Unavailable")
            self.upload_card.update_value("Unavailable")

    # =================================================
    # PLACEHOLDER MODULE PAGES
    # =================================================

    def create_placeholder_page(self, name):

        page = QWidget()

        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)

        heading = QLabel(name)
        heading.setObjectName("pageTitle")

        description = QLabel(
            "This module is under development.\n"
            "Features will be implemented and tested "
            "in upcoming development stages."
        )

        description.setObjectName("muted")

        layout.addWidget(heading)
        layout.addWidget(description)
        layout.addStretch()

        return page

    # =================================================
    # NAVIGATION
    # =================================================

    def change_page(self, index):

        self.stack.setCurrentIndex(index)

        self.page_title.setText(self.pages[index])

        for i, button in enumerate(self.nav_buttons):

            if i == index:
                button.setObjectName("navActive")
            else:
                button.setObjectName("navButton")

            button.style().unpolish(button)
            button.style().polish(button)
            button.update()

    # =================================================
    # CLOSE EVENT
    # =================================================

    def closeEvent(self, event):

        self.network_timer.stop()
        event.accept()


# =====================================================
# APPLICATION ENTRY POINT
# =====================================================

def main():

    app = QApplication(sys.argv)

    app.setApplicationName("KOUSER FIREWALL")

    window = KouserFirewall()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()

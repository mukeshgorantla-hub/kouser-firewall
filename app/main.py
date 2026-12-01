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
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QAbstractItemView,
    QLineEdit,
    QComboBox,
    QMessageBox,
)

from PySide6.QtCore import Qt, QTimer, QThread, Signal
from PySide6.QtGui import QColor

from app.database.activity_log import ActivityLogger
from app.security.threat_detector import ThreatDetector, CHECKS
from app.firewall.firewall_rules import load_firewall_rules
from app.firewall.firewall_status import (
    get_firewall_status,
    summarize_firewall_status,
)
from app.monitoring.connection_monitor import ConnectionMonitor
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

    def update_color(self, color):
        self.value_label.setStyleSheet(f"color: {color};")


# =====================================================
# BACKGROUND LOADER FOR FIREWALL RULES
# =====================================================

class RulesLoader(QThread):
    """Reads Windows Firewall rules without freezing the window."""

    loaded = Signal(list, str)

    def run(self):
        rules, error = load_firewall_rules()
        self.loaded.emit(rules, error)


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
            "Connections",
            "Firewall Rules",
            "Threat Detection",
            "Activity Logs",
            "Settings",
        ]

        self.page_titles = [
            "Security Dashboard",
            "Network Monitor",
            "Application Connections",
            "Firewall Rules",
            "Threat Detection",
            "Activity Logs",
            "Settings",
        ]

        self.nav_buttons = []
        self.latest_connections = []

        # Activity log (local SQLite) and event tracking
        self.logger = ActivityLogger()
        self.known_apps = set()
        self.known_listeners = set()
        self.connections_baseline_done = False
        self.last_firewall_headline = None

        # Firewall rules (read-only list, loaded in the background)
        self.all_rules = []
        self.known_rule_ids = None
        self.rules_thread = None

        # Threat detection (explainable behaviour checks)
        self.threat_detector = ThreatDetector()
        self.selected_alert_id = None

        # Initialize monitoring systems
        self.network_monitor = NetworkMonitor()
        self.connection_monitor = ConnectionMonitor()

        self.apply_theme()
        self.create_interface()

        # Network statistics refresh every second
        self.network_timer = QTimer(self)
        self.network_timer.timeout.connect(
            self.update_network_stats
        )
        self.network_timer.start(1000)

        # Active connections refresh every two seconds
        self.connection_timer = QTimer(self)
        self.connection_timer.timeout.connect(
            self.update_connections
        )
        self.connection_timer.start(2000)

        self.add_log(
            "INFO", "System",
            "KOUSER FIREWALL started (monitoring only, no blocking)"
        )

        # Windows Firewall status refreshes every five seconds
        self.firewall_timer = QTimer(self)
        self.firewall_timer.timeout.connect(
            self.update_firewall_status
        )
        self.firewall_timer.start(5000)

        # Initial data update
        self.update_network_stats()
        self.update_connections()
        self.update_firewall_status()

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
                border: none;
                border-radius: 7px;
                padding: 13px;
                text-align: left;
                font-weight: bold;
            }}

            QPushButton#actionButton,
            QMessageBox QPushButton {{
                background-color: {COLORS["card_alt"]};
                color: {COLORS["white"]};
                border: 1px solid {COLORS["border"]};
                border-radius: 7px;
                padding: 7px 16px;
            }}

            QPushButton#actionButton:hover,
            QMessageBox QPushButton:hover {{
                background-color: {COLORS["hover"]};
                border: 1px solid {COLORS["electric_blue"]};
            }}

            QMessageBox {{
                background-color: {COLORS["card"]};
            }}

            QMessageBox QLabel {{
                color: {COLORS["white"]};
            }}

            QTableWidget {{
                background-color: {COLORS["card_alt"]};
                alternate-background-color: {COLORS["card"]};
                color: {COLORS["white"]};
                border: 1px solid {COLORS["border"]};
                gridline-color: {COLORS["border"]};
                selection-background-color: {COLORS["primary_blue"]};
            }}

            QLineEdit, QComboBox {{
                background-color: {COLORS["card_alt"]};
                color: {COLORS["white"]};
                border: 1px solid {COLORS["border"]};
                border-radius: 7px;
                padding: 7px 10px;
            }}

            QLineEdit:focus, QComboBox:focus {{
                border: 1px solid {COLORS["electric_blue"]};
            }}

            QComboBox QAbstractItemView {{
                background-color: {COLORS["card_alt"]};
                color: {COLORS["white"]};
                selection-background-color: {COLORS["primary_blue"]};
                border: 1px solid {COLORS["border"]};
            }}

            QHeaderView::section {{
                background-color: {COLORS["sidebar"]};
                color: {COLORS["electric_blue"]};
                padding: 8px;
                border: 1px solid {COLORS["border"]};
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
            button.setCursor(Qt.CursorShape.PointingHandCursor)

            button.clicked.connect(
                lambda checked=False, i=index:
                self.change_page(i)
            )

            self.nav_buttons.append(button)
            layout.addWidget(button)

        layout.addStretch()

        footer = QLabel(
            "KOUSER FIREWALL\n"
            "Version 0.6.0\n"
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
        self.stack.addWidget(self.create_connections_page())

        for name in self.pages[3:]:

            if name == "Firewall Rules":
                self.stack.addWidget(self.create_rules_page())
            elif name == "Threat Detection":
                self.stack.addWidget(self.create_threat_page())
            elif name == "Activity Logs":
                self.stack.addWidget(self.create_logs_page())
            else:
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
            "Windows Firewall status: Read-only monitoring.",
            "Activity logging: Active (stored locally on this PC).",
            "Threat detection: Active (behaviour checks, monitoring only).",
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

        # NETWORK STATISTICS CARDS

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

        # PACKET STATISTICS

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

        # MONITORING NOTICE

        note = QLabel(
            "Monitoring only: KOUSER FIREWALL is currently "
            "reading network statistics and active connections. "
            "No connections are being blocked or modified."
        )

        note.setObjectName("muted")
        note.setWordWrap(True)

        layout.addWidget(note)
        layout.addStretch()

        return page

    # =================================================
    # CONNECTIONS PAGE
    # =================================================

    def create_connections_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(15)

        heading = QLabel("LIVE APPLICATION CONNECTIONS")
        heading.setStyleSheet(
            f"color: {COLORS['electric_blue']};"
            "font-size: 20px;"
            "font-weight: bold;"
        )

        description = QLabel(
            "Monitor active TCP and UDP connections detected by Windows."
        )
        description.setObjectName("muted")

        layout.addWidget(heading)
        layout.addWidget(description)

        # CONNECTION SUMMARY CARDS

        grid = QGridLayout()
        grid.setSpacing(12)

        self.total_connections_card = StatusCard(
            "TOTAL CONNECTIONS",
            "0",
            "All detected network connections",
            COLORS["electric_blue"],
        )

        self.established_card = StatusCard(
            "ESTABLISHED",
            "0",
            "Established connections",
            COLORS["safe_green"],
        )

        self.listening_card = StatusCard(
            "LISTENING",
            "0",
            "Applications waiting for connections",
            COLORS["warning"],
        )

        grid.addWidget(self.total_connections_card, 0, 0)
        grid.addWidget(self.established_card, 0, 1)
        grid.addWidget(self.listening_card, 0, 2)

        layout.addLayout(grid)

        # CONNECTION TABLE

        connection_panel = QFrame()
        connection_panel.setObjectName("panel")

        connection_layout = QVBoxLayout(connection_panel)
        connection_layout.setContentsMargins(15, 15, 15, 15)
        connection_layout.setSpacing(10)

        # FILTER BAR

        filter_layout = QHBoxLayout()
        filter_layout.setSpacing(10)

        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText(
            "Search application, PID, IP address or port..."
        )
        self.search_box.setClearButtonEnabled(True)

        self.status_filter = QComboBox()
        self.status_filter.addItems([
            "All Statuses",
            "Established",
            "Listening",
            "Other",
        ])

        self.protocol_filter = QComboBox()
        self.protocol_filter.addItems([
            "All Protocols",
            "TCP",
            "UDP",
        ])

        filter_layout.addWidget(self.search_box, 1)
        filter_layout.addWidget(self.status_filter)
        filter_layout.addWidget(self.protocol_filter)

        # Re-filter instantly when the person changes any filter
        self.search_box.textChanged.connect(
            self.refresh_connection_table
        )
        self.status_filter.currentIndexChanged.connect(
            self.refresh_connection_table
        )
        self.protocol_filter.currentIndexChanged.connect(
            self.refresh_connection_table
        )

        self.connection_count_label = QLabel(
            "Active connections detected: Reading..."
        )
        self.connection_count_label.setObjectName("muted")

        self.connection_table = QTableWidget(0, 6)

        self.connection_table.setHorizontalHeaderLabels([
            "Application",
            "PID",
            "Protocol",
            "Local Address",
            "Remote Address",
            "Status",
        ])

        self.connection_table.setMinimumHeight(300)
        self.connection_table.setAlternatingRowColors(True)

        self.connection_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )

        self.connection_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        self.connection_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )

        self.connection_table.verticalHeader().setVisible(False)

        header = self.connection_table.horizontalHeader()

        header.setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )

        header.setStretchLastSection(True)

        connection_layout.addLayout(filter_layout)
        connection_layout.addWidget(self.connection_count_label)
        connection_layout.addWidget(self.connection_table)

        # Table gets all spare vertical space
        layout.addWidget(connection_panel, 1)

        return page

    # =================================================
    # PLACEHOLDER PAGES
    # =================================================

    def create_placeholder_page(self, name):

        page = QWidget()

        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(15)

        heading = QLabel(name.upper())
        heading.setStyleSheet(
            f"color: {COLORS['electric_blue']};"
            "font-size: 20px;"
            "font-weight: bold;"
        )

        panel = QFrame()
        panel.setObjectName("panel")

        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(20, 18, 20, 18)

        message = QLabel(
            f"{name} will be developed in a future stage.\n"
            "This section is not implemented yet."
        )
        message.setObjectName("muted")
        message.setWordWrap(True)

        panel_layout.addWidget(message)

        layout.addWidget(heading)
        layout.addWidget(panel)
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
    # UPDATE LIVE APPLICATION CONNECTIONS
    # =================================================

    @staticmethod
    def format_address(ip, port):
        """Return 'ip:port' (or '[ipv6]:port'); '-' if no address."""

        if not ip:
            return "-"

        ip = str(ip)
        port = str(port) if port not in (None, "") else "-"

        if ":" in ip:
            return f"[{ip}]:{port}"

        return f"{ip}:{port}"

    def update_connections(self):
        """Fetch fresh connections, update the cards, redraw the table."""

        try:
            connections = self.connection_monitor.get_connections()
            self.latest_connections = connections

            total_count = len(connections)

            established_count = sum(
                1 for item in connections
                if str(item.get("status", "")).upper() == "ESTABLISHED"
            )

            listening_count = sum(
                1 for item in connections
                if str(item.get("status", "")).upper() == "LISTEN"
            )

            self.total_connections_card.update_value(
                str(total_count)
            )
            self.established_card.update_value(
                str(established_count)
            )
            self.listening_card.update_value(
                str(listening_count)
            )

            self.track_connection_events(connections)
            self.run_threat_checks(connections)
            self.refresh_connection_table()

        except Exception as error:

            print("Connection monitoring error:", error)

            self.connection_count_label.setText(
                "Unable to retrieve active connections."
            )

    def get_filtered_connections(self):
        """Return the latest connections that match the filter bar."""

        search = self.search_box.text().strip().lower()
        status_choice = self.status_filter.currentText()
        protocol_choice = self.protocol_filter.currentText()

        results = []

        for item in self.latest_connections:

            status = str(item.get("status", "")).upper()
            protocol = str(item.get("protocol", "")).upper()

            if status_choice == "Established" and status != "ESTABLISHED":
                continue

            if status_choice == "Listening" and status != "LISTEN":
                continue

            if status_choice == "Other" and status in (
                "ESTABLISHED", "LISTEN"
            ):
                continue

            if protocol_choice != "All Protocols" and protocol != protocol_choice:
                continue

            if search:
                searchable = " ".join([
                    str(item.get("process_name", "")),
                    str(item.get("pid", "")),
                    self.format_address(
                        item.get("local_ip"), item.get("local_port")
                    ),
                    self.format_address(
                        item.get("remote_ip"), item.get("remote_port")
                    ),
                ]).lower()

                if search not in searchable:
                    continue

            results.append(item)

        return results

    def refresh_connection_table(self, *args):
        """Redraw the table using the current filters.

        Accepts *args so it can be connected directly to Qt signals.
        """

        try:
            shown = self.get_filtered_connections()

            self.connection_table.setUpdatesEnabled(False)

            try:
                self.connection_table.setRowCount(len(shown))

                for row, item in enumerate(shown):

                    values = [
                        item.get("process_name", "Unknown"),
                        str(item.get("pid", "N/A")),
                        item.get("protocol", "-"),
                        self.format_address(
                            item.get("local_ip"),
                            item.get("local_port"),
                        ),
                        self.format_address(
                            item.get("remote_ip"),
                            item.get("remote_port"),
                        ),
                        item.get("status", "-"),
                    ]

                    for column, value in enumerate(values):
                        self.connection_table.setItem(
                            row,
                            column,
                            QTableWidgetItem(str(value)),
                        )
            finally:
                self.connection_table.setUpdatesEnabled(True)

            self.connection_count_label.setText(
                f"Showing {len(shown)} of "
                f"{len(self.latest_connections)} connections"
            )

        except Exception as error:

            print("Connection table error:", error)

            self.connection_count_label.setText(
                "Unable to display connections."
            )

    # =================================================
    # WINDOWS FIREWALL STATUS (READ-ONLY)
    # =================================================

    def update_firewall_status(self):
        """Show whether Windows Defender Firewall is on. Changes nothing."""

        level_colors = {
            "ok": COLORS["safe_green"],
            "warning": COLORS["warning"],
            "danger": COLORS["danger"],
        }

        try:
            status = get_firewall_status()
            headline, description, level = summarize_firewall_status(status)

            # Log only when the status actually changes
            if headline != self.last_firewall_headline:
                self.add_log(
                    "INFO" if level == "ok" else "WARNING",
                    "Firewall",
                    f"Windows Firewall status: {headline} - {description}",
                )
                self.last_firewall_headline = headline

            self.firewall_card.update_value(headline)
            self.firewall_card.update_color(
                level_colors.get(level, COLORS["warning"])
            )
            self.firewall_card.update_description(
                description + " (read-only)"
            )

        except Exception as error:

            print("Firewall status error:", error)

            self.firewall_card.update_value("Unknown")
            self.firewall_card.update_color(COLORS["warning"])
            self.firewall_card.update_description(
                "Could not read Windows Firewall status"
            )

    # =================================================
    # ACTIVITY LOGS
    # =================================================

    def add_log(self, level, category, message):
        """Save an event and refresh the log table if it is on screen."""

        self.logger.log(level, category, message)

        if (
            hasattr(self, "stack")
            and self.pages[self.stack.currentIndex()] == "Activity Logs"
        ):
            self.refresh_log_table()

    def track_connection_events(self, connections):
        """Log applications and listening ports first seen this session.

        The first scan is only a baseline (one summary entry), so the
        log is not flooded with everything already running at startup.
        """

        max_events_per_scan = 10

        current_apps = {}
        current_listeners = set()

        for item in connections:

            name = str(item.get("process_name", "Unknown"))
            status = str(item.get("status", "")).upper()

            if name in ("Unknown", "Unavailable"):
                continue

            if status == "ESTABLISHED":
                current_apps.setdefault(name, item.get("pid", "N/A"))

            elif status == "LISTEN":
                current_listeners.add((
                    name,
                    str(item.get("protocol", "TCP")),
                    str(item.get("local_port", "")),
                ))

        new_apps = sorted(set(current_apps) - self.known_apps)
        new_listeners = sorted(current_listeners - self.known_listeners)

        if not self.connections_baseline_done:

            self.add_log(
                "INFO", "Connections",
                f"Baseline scan: {len(current_apps)} applications with "
                f"active connections and {len(current_listeners)} "
                f"listening ports detected at startup",
            )
            self.connections_baseline_done = True

        else:

            events = []

            for name in new_apps:
                events.append((
                    "Connections",
                    f"First active connection this session: "
                    f"{name} (PID {current_apps[name]})",
                ))

            for name, protocol, port in new_listeners:
                events.append((
                    "Connections",
                    f"New listening port: {protocol} {port} "
                    f"opened by {name}",
                ))

            for category, message in events[:max_events_per_scan]:
                self.add_log("INFO", category, message)

            extra = len(events) - max_events_per_scan

            if extra > 0:
                self.add_log(
                    "INFO", "Connections",
                    f"...and {extra} more new connection events",
                )

        self.known_apps.update(new_apps)
        self.known_listeners.update(new_listeners)

    def create_logs_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(15)

        heading = QLabel("ACTIVITY LOGS")
        heading.setStyleSheet(
            f"color: {COLORS['electric_blue']};"
            "font-size: 20px;"
            "font-weight: bold;"
        )

        description = QLabel(
            "Events recorded by KOUSER FIREWALL. "
            "Logs are stored locally on this PC."
        )
        description.setObjectName("muted")

        layout.addWidget(heading)
        layout.addWidget(description)

        panel = QFrame()
        panel.setObjectName("panel")

        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(15, 15, 15, 15)
        panel_layout.setSpacing(10)

        # FILTER BAR

        filter_layout = QHBoxLayout()
        filter_layout.setSpacing(10)

        self.log_search = QLineEdit()
        self.log_search.setPlaceholderText(
            "Search events..."
        )
        self.log_search.setClearButtonEnabled(True)

        self.log_level_filter = QComboBox()
        self.log_level_filter.addItems([
            "All Levels",
            "INFO",
            "WARNING",
        ])

        self.clear_logs_button = QPushButton("Clear Logs")
        self.clear_logs_button.setObjectName("actionButton")
        self.clear_logs_button.setCursor(
            Qt.CursorShape.PointingHandCursor
        )

        filter_layout.addWidget(self.log_search, 1)
        filter_layout.addWidget(self.log_level_filter)
        filter_layout.addWidget(self.clear_logs_button)

        self.log_search.textChanged.connect(self.refresh_log_table)
        self.log_level_filter.currentIndexChanged.connect(
            self.refresh_log_table
        )
        self.clear_logs_button.clicked.connect(self.clear_logs)

        self.log_count_label = QLabel("Loading events...")
        self.log_count_label.setObjectName("muted")

        # TABLE

        self.log_table = QTableWidget(0, 4)

        self.log_table.setHorizontalHeaderLabels([
            "Time",
            "Level",
            "Category",
            "Message",
        ])

        self.log_table.setMinimumHeight(300)
        self.log_table.setAlternatingRowColors(True)

        self.log_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.log_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.log_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.log_table.verticalHeader().setVisible(False)

        header = self.log_table.horizontalHeader()
        header.setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )
        header.setStretchLastSection(True)

        location = QLabel(f"Log file: {self.logger.db_path}")
        location.setObjectName("muted")
        location.setWordWrap(True)

        panel_layout.addLayout(filter_layout)
        panel_layout.addWidget(self.log_count_label)
        panel_layout.addWidget(self.log_table)
        panel_layout.addWidget(location)

        layout.addWidget(panel, 1)

        return page

    def refresh_log_table(self, *args):
        """Reload events from the database using the current filters."""

        try:
            level = self.log_level_filter.currentText()

            if level == "All Levels":
                level = None

            rows = self.logger.get_logs(
                limit=500,
                level=level,
                search=self.log_search.text().strip(),
            )

            self.log_table.setUpdatesEnabled(False)

            try:
                self.log_table.setRowCount(len(rows))

                for row_index, row in enumerate(rows):

                    values = [
                        row["timestamp"],
                        row["level"],
                        row["category"],
                        row["message"],
                    ]

                    for column, value in enumerate(values):

                        item = QTableWidgetItem(str(value))

                        if row["level"] == "WARNING":
                            item.setForeground(
                                QColor(COLORS["warning"])
                            )

                        self.log_table.setItem(
                            row_index, column, item
                        )
            finally:
                self.log_table.setUpdatesEnabled(True)

            self.log_count_label.setText(
                f"Showing {len(rows)} of {self.logger.count()} "
                f"recorded events (newest first, up to 500 shown)"
            )

        except Exception as error:

            print("Activity log display error:", error)

            self.log_count_label.setText(
                "Unable to display activity logs."
            )

    def clear_logs(self):
        """Ask for confirmation, then delete all stored events."""

        answer = QMessageBox.question(
            self,
            "Clear Activity Logs",
            "Delete all recorded events?\nThis cannot be undone.",
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )

        if answer == QMessageBox.StandardButton.Yes:

            self.logger.clear()
            self.add_log(
                "INFO", "System", "Activity log cleared by user"
            )
            self.refresh_log_table()

    # =================================================
    # FIREWALL RULES (READ-ONLY)
    # =================================================

    def create_rules_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(15)

        heading = QLabel("WINDOWS FIREWALL RULES")
        heading.setStyleSheet(
            f"color: {COLORS['electric_blue']};"
            "font-size: 20px;"
            "font-weight: bold;"
        )

        description = QLabel(
            "Read-only view of the rules in Windows Defender Firewall. "
            "KOUSER FIREWALL does not add, change or delete any rule."
        )
        description.setObjectName("muted")
        description.setWordWrap(True)

        layout.addWidget(heading)
        layout.addWidget(description)

        # SUMMARY CARDS

        grid = QGridLayout()
        grid.setSpacing(12)

        self.rules_total_card = StatusCard(
            "TOTAL RULES",
            "0",
            "Rules found in Windows Firewall",
            COLORS["electric_blue"],
        )

        self.rules_enabled_card = StatusCard(
            "ENABLED RULES",
            "0",
            "Rules currently in effect",
            COLORS["safe_green"],
        )

        self.rules_block_card = StatusCard(
            "BLOCK RULES",
            "0",
            "Enabled rules that block traffic",
            COLORS["warning"],
        )

        grid.addWidget(self.rules_total_card, 0, 0)
        grid.addWidget(self.rules_enabled_card, 0, 1)
        grid.addWidget(self.rules_block_card, 0, 2)

        layout.addLayout(grid)

        # TABLE PANEL

        panel = QFrame()
        panel.setObjectName("panel")

        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(15, 15, 15, 15)
        panel_layout.setSpacing(10)

        # Filter bar

        filter_layout = QHBoxLayout()
        filter_layout.setSpacing(10)

        self.rules_search = QLineEdit()
        self.rules_search.setPlaceholderText(
            "Search rule name, program or port..."
        )
        self.rules_search.setClearButtonEnabled(True)

        self.rules_direction_filter = QComboBox()
        self.rules_direction_filter.addItems([
            "All Directions", "Inbound", "Outbound",
        ])

        self.rules_action_filter = QComboBox()
        self.rules_action_filter.addItems([
            "All Actions", "Allow", "Block",
        ])

        self.rules_status_filter = QComboBox()
        self.rules_status_filter.addItems([
            "All Statuses", "Enabled", "Disabled",
        ])

        self.rules_refresh_button = QPushButton("Refresh")
        self.rules_refresh_button.setObjectName("actionButton")
        self.rules_refresh_button.setCursor(
            Qt.CursorShape.PointingHandCursor
        )

        filter_layout.addWidget(self.rules_search, 1)
        filter_layout.addWidget(self.rules_direction_filter)
        filter_layout.addWidget(self.rules_action_filter)
        filter_layout.addWidget(self.rules_status_filter)
        filter_layout.addWidget(self.rules_refresh_button)

        # Typing waits 250 ms before filtering (keeps typing smooth)
        self.rules_filter_timer = QTimer(self)
        self.rules_filter_timer.setSingleShot(True)
        self.rules_filter_timer.setInterval(250)
        self.rules_filter_timer.timeout.connect(
            self.refresh_rules_table
        )

        self.rules_search.textChanged.connect(
            lambda text: self.rules_filter_timer.start()
        )
        self.rules_direction_filter.currentIndexChanged.connect(
            self.refresh_rules_table
        )
        self.rules_action_filter.currentIndexChanged.connect(
            self.refresh_rules_table
        )
        self.rules_status_filter.currentIndexChanged.connect(
            self.refresh_rules_table
        )
        self.rules_refresh_button.clicked.connect(
            self.load_rules_async
        )

        self.rules_count_label = QLabel(
            "Open this page to load the rules..."
        )
        self.rules_count_label.setObjectName("muted")

        # Table

        self.rules_table = QTableWidget(0, 9)

        self.rules_table.setHorizontalHeaderLabels([
            "Rule Name",
            "Direction",
            "Action",
            "Enabled",
            "Protocol",
            "Local Port",
            "Remote Port",
            "Program",
            "Profiles",
        ])

        self.rules_table.setMinimumHeight(300)
        self.rules_table.setAlternatingRowColors(True)
        self.rules_table.setTextElideMode(
            Qt.TextElideMode.ElideMiddle
        )

        self.rules_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.rules_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.rules_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.rules_table.verticalHeader().setVisible(False)

        # Fixed column widths: much lighter than auto-sizing hundreds of rows
        header = self.rules_table.horizontalHeader()
        header.setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )
        header.setStretchLastSection(True)

        for column, width in enumerate(
            [300, 85, 70, 75, 80, 100, 100, 260]
        ):
            self.rules_table.setColumnWidth(column, width)

        note = QLabel(
            "Rules are read from the Windows registry. Hover over a "
            "name or program to see it in full. Disabled rules are dimmed."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)

        panel_layout.addLayout(filter_layout)
        panel_layout.addWidget(self.rules_count_label)
        panel_layout.addWidget(self.rules_table)
        panel_layout.addWidget(note)

        layout.addWidget(panel, 1)

        return page

    def load_rules_async(self):
        """Start reading the rules in the background (read-only)."""

        if self.rules_thread is not None and self.rules_thread.isRunning():
            return

        self.rules_count_label.setText(
            "Loading Windows Firewall rules..."
        )

        self.rules_thread = RulesLoader(self)
        self.rules_thread.loaded.connect(self.on_rules_loaded)
        self.rules_thread.start()

    def on_rules_loaded(self, rules, error):
        """Receive the rules, update cards, log any changes, redraw."""

        if error:

            self.rules_count_label.setText(error)
            self.add_log("WARNING", "Firewall Rules", error)
            return

        self.all_rules = rules

        enabled_rules = [r for r in rules if r["enabled"]]
        block_rules = [
            r for r in enabled_rules if r["action"] == "Block"
        ]

        self.rules_total_card.update_value(str(len(rules)))
        self.rules_enabled_card.update_value(str(len(enabled_rules)))
        self.rules_block_card.update_value(str(len(block_rules)))

        # Log rule changes since the previous load
        by_id = {rule["id"]: rule for rule in rules}

        if self.known_rule_ids is None:

            self.add_log(
                "INFO", "Firewall Rules",
                f"Loaded {len(rules)} Windows Firewall rules "
                f"(read-only baseline)",
            )

        else:

            new_ids = [
                rule_id for rule_id in by_id
                if rule_id not in self.known_rule_ids
            ]
            removed_count = len(
                [i for i in self.known_rule_ids if i not in by_id]
            )

            for rule_id in new_ids[:5]:

                rule = by_id[rule_id]

                inbound_allow = (
                    rule["enabled"]
                    and rule["direction"] == "Inbound"
                    and rule["action"] == "Allow"
                )

                self.add_log(
                    "WARNING" if inbound_allow else "INFO",
                    "Firewall Rules",
                    f"New Windows Firewall rule: {rule['name']} "
                    f"({rule['direction']}, {rule['action']}, "
                    f"{'enabled' if rule['enabled'] else 'disabled'})",
                )

            if len(new_ids) > 5:
                self.add_log(
                    "INFO", "Firewall Rules",
                    f"...and {len(new_ids) - 5} more new rules",
                )

            if removed_count:
                self.add_log(
                    "INFO", "Firewall Rules",
                    f"{removed_count} Windows Firewall rule(s) removed",
                )

        self.known_rule_ids = set(by_id)

        self.refresh_rules_table()

    def refresh_rules_table(self, *args):
        """Redraw the rules table using the current filters."""

        try:
            search = self.rules_search.text().strip().lower()
            direction = self.rules_direction_filter.currentText()
            action = self.rules_action_filter.currentText()
            status = self.rules_status_filter.currentText()

            shown = []

            for rule in self.all_rules:

                if direction != "All Directions" and rule["direction"] != direction:
                    continue

                if action != "All Actions" and rule["action"] != action:
                    continue

                if status == "Enabled" and not rule["enabled"]:
                    continue

                if status == "Disabled" and rule["enabled"]:
                    continue

                if search and search not in rule["search_text"]:
                    continue

                shown.append(rule)

            self.rules_table.setUpdatesEnabled(False)

            try:
                self.rules_table.setRowCount(len(shown))

                for row, rule in enumerate(shown):

                    values = [
                        rule["name"],
                        rule["direction"],
                        rule["action"],
                        "Yes" if rule["enabled"] else "No",
                        rule["protocol"],
                        rule["local_ports"],
                        rule["remote_ports"],
                        rule["program"],
                        rule["profiles"],
                    ]

                    for column, value in enumerate(values):

                        item = QTableWidgetItem(str(value))

                        if column in (0, 7):
                            item.setToolTip(str(value))

                        if not rule["enabled"]:
                            item.setForeground(QColor(COLORS["muted"]))

                        elif column == 2 and rule["action"] == "Block":
                            item.setForeground(QColor(COLORS["warning"]))

                        self.rules_table.setItem(row, column, item)
            finally:
                self.rules_table.setUpdatesEnabled(True)

            self.rules_count_label.setText(
                f"Showing {len(shown)} of {len(self.all_rules)} rules"
            )

        except Exception as error:

            print("Firewall rules display error:", error)

            self.rules_count_label.setText(
                "Unable to display firewall rules."
            )

    # =================================================
    # THREAT DETECTION (WARNINGS ONLY - NOTHING IS BLOCKED)
    # =================================================

    def create_threat_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(15)

        heading = QLabel("THREAT DETECTION")
        heading.setStyleSheet(
            f"color: {COLORS['electric_blue']};"
            "font-size: 20px;"
            "font-weight: bold;"
        )

        description = QLabel(
            "Explainable behaviour checks on live connections. Alerts "
            "are warnings to review, not proof of malware, and nothing "
            "is blocked."
        )
        description.setObjectName("muted")
        description.setWordWrap(True)

        layout.addWidget(heading)
        layout.addWidget(description)

        # SUMMARY CARDS

        grid = QGridLayout()
        grid.setSpacing(12)

        self.threat_active_card = StatusCard(
            "ACTIVE ALERTS",
            "0",
            "Warnings that are happening now",
            COLORS["safe_green"],
        )

        self.threat_medium_card = StatusCard(
            "MEDIUM",
            "0",
            "Worth a closer look",
            COLORS["warning"],
        )

        self.threat_low_card = StatusCard(
            "LOW",
            "0",
            "Often normal behaviour",
            COLORS["electric_blue"],
        )

        grid.addWidget(self.threat_active_card, 0, 0)
        grid.addWidget(self.threat_medium_card, 0, 1)
        grid.addWidget(self.threat_low_card, 0, 2)

        layout.addLayout(grid)

        # ALERT TABLE + EXPLANATION

        panel = QFrame()
        panel.setObjectName("panel")

        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(15, 15, 15, 15)
        panel_layout.setSpacing(10)

        self.threat_count_label = QLabel(
            "No alerts. Checks run every 2 seconds."
        )
        self.threat_count_label.setObjectName("muted")

        self.threat_table = QTableWidget(0, 7)

        self.threat_table.setHorizontalHeaderLabels([
            "First Seen",
            "Severity",
            "Check",
            "Application",
            "PID",
            "Details",
            "Status",
        ])

        self.threat_table.setMinimumHeight(150)
        self.threat_table.setAlternatingRowColors(True)
        self.threat_table.setTextElideMode(
            Qt.TextElideMode.ElideRight
        )
        self.threat_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.threat_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.threat_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.threat_table.verticalHeader().setVisible(False)

        header = self.threat_table.horizontalHeader()
        header.setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )
        header.setStretchLastSection(True)

        for column, width in enumerate(
            [150, 75, 185, 140, 60, 300]
        ):
            self.threat_table.setColumnWidth(column, width)

        self.threat_table.itemSelectionChanged.connect(
            self.on_threat_selection_changed
        )

        self.threat_explanation = QLabel()
        self.threat_explanation.setObjectName("muted")
        self.threat_explanation.setWordWrap(True)
        self.threat_explanation.setAlignment(
            Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft
        )
        self.threat_explanation.setMinimumHeight(110)
        self.threat_explanation.setText(self.default_threat_text())

        panel_layout.addWidget(self.threat_count_label)
        panel_layout.addWidget(self.threat_table, 1)
        panel_layout.addWidget(self.threat_explanation)

        layout.addWidget(panel, 1)

        return page

    def default_threat_text(self):
        """Text shown when no alert is selected: how detection works."""

        lines = ["Checks performed every 2 seconds (TCP connections):"]

        for check in CHECKS.values():
            lines.append(
                f"  •  {check['title']} ({check['severity']}): "
                f"{check['rule']}"
            )

        lines.append(
            "Select an alert above to see why it was flagged. "
            "Alerts are warnings, not proof of malware."
        )

        return "\n".join(lines)

    def run_threat_checks(self, connections):
        """Run the behaviour checks on the latest connection scan."""

        try:
            new_alerts, changed = self.threat_detector.analyze(
                connections
            )

            for alert in new_alerts:
                self.add_log(
                    "WARNING" if alert["severity"] == "Medium" else "INFO",
                    "Threat Detection",
                    f"{alert['title']}: {alert['process']} "
                    f"(PID {alert['pid']}) - {alert['details']}",
                )

            active = self.threat_detector.active_alerts()

            # Dashboard card
            self.threat_card.update_value(str(len(active)))
            self.threat_card.update_color(
                COLORS["warning"] if active else COLORS["safe_green"]
            )
            self.threat_card.update_description(
                f"{len(active)} behaviour warning(s) to review"
                if active
                else "No warnings. Behaviour checks active"
            )

            if changed:
                self.refresh_threat_table()

        except Exception as error:

            print("Threat detection error:", error)

    def refresh_threat_table(self):
        """Redraw the alert table, keeping the selected alert."""

        try:
            alerts = self.threat_detector.sorted_alerts()
            active = [a for a in alerts if a["active"]]

            medium = sum(1 for a in active if a["severity"] == "Medium")
            low = sum(1 for a in active if a["severity"] == "Low")

            self.threat_active_card.update_value(str(len(active)))
            self.threat_active_card.update_color(
                COLORS["warning"] if active else COLORS["safe_green"]
            )
            self.threat_medium_card.update_value(str(medium))
            self.threat_low_card.update_value(str(low))

            self.threat_table.blockSignals(True)
            self.threat_table.setUpdatesEnabled(False)

            try:
                self.threat_table.setRowCount(len(alerts))

                selected_row = None

                for row, alert in enumerate(alerts):

                    values = [
                        alert["first_seen"],
                        alert["severity"],
                        alert["title"],
                        alert["process"],
                        str(alert["pid"]),
                        alert["details"],
                        "Active" if alert["active"] else "Cleared",
                    ]

                    for column, value in enumerate(values):

                        item = QTableWidgetItem(str(value))

                        if column == 0:
                            item.setData(
                                Qt.ItemDataRole.UserRole, alert["id"]
                            )

                        if column == 5:
                            item.setToolTip(str(value))

                        if not alert["active"]:
                            item.setForeground(QColor(COLORS["muted"]))
                        elif column == 1 and alert["severity"] == "Medium":
                            item.setForeground(QColor(COLORS["warning"]))

                        self.threat_table.setItem(row, column, item)

                    if alert["id"] == self.selected_alert_id:
                        selected_row = row

                if selected_row is not None:
                    self.threat_table.selectRow(selected_row)

            finally:
                self.threat_table.setUpdatesEnabled(True)
                self.threat_table.blockSignals(False)

            if alerts:
                self.threat_count_label.setText(
                    f"{len(active)} active and "
                    f"{len(alerts) - len(active)} cleared alert(s) "
                    f"this session"
                )
            else:
                self.threat_count_label.setText(
                    "No alerts. Checks run every 2 seconds."
                )

            self.show_selected_alert()

        except Exception as error:

            print("Threat table error:", error)

    def on_threat_selection_changed(self):

        items = self.threat_table.selectedItems()

        if items:
            first = self.threat_table.item(items[0].row(), 0)
            self.selected_alert_id = first.data(
                Qt.ItemDataRole.UserRole
            )
        else:
            self.selected_alert_id = None

        self.show_selected_alert()

    def show_selected_alert(self):
        """Explain the selected alert in plain English."""

        selected = None

        for alert in self.threat_detector.alerts.values():
            if alert["id"] == self.selected_alert_id:
                selected = alert
                break

        if selected is None:
            self.threat_explanation.setText(self.default_threat_text())
            return

        check = CHECKS[selected["check_id"]]

        self.threat_explanation.setText(
            f"{selected['title']}  ({selected['severity']})\n"
            f"What was seen: {selected['process']} "
            f"(PID {selected['pid']}) - {selected['details']}\n"
            f"Why it was flagged: {check['what']}\n"
            f"Often normal when: {check['normal']}\n"
            f"This is a behaviour warning, not proof of malware. "
            f"KOUSER FIREWALL has not blocked anything."
        )

    # =================================================
    # PAGE NAVIGATION
    # =================================================

    def change_page(self, index):

        self.stack.setCurrentIndex(index)
        self.page_title.setText(self.page_titles[index])

        for i, button in enumerate(self.nav_buttons):

            button.setObjectName(
                "navActive" if i == index else "navButton"
            )

            # Re-apply the stylesheet so the new objectName takes effect
            button.style().unpolish(button)
            button.style().polish(button)

        if self.pages[index] == "Firewall Rules":
            self.load_rules_async()

        if self.pages[index] == "Threat Detection":
            self.refresh_threat_table()

        if self.pages[index] == "Activity Logs":
            self.refresh_log_table()

    # =================================================
    # CLEAN SHUTDOWN
    # =================================================

    def closeEvent(self, event):

        self.network_timer.stop()
        self.connection_timer.stop()
        self.firewall_timer.stop()
        self.rules_filter_timer.stop()

        if self.rules_thread is not None and self.rules_thread.isRunning():
            self.rules_thread.wait(3000)

        self.logger.log("INFO", "System", "KOUSER FIREWALL stopped")
        self.logger.close()

        event.accept()


# =====================================================
# APPLICATION ENTRY POINT
# =====================================================

def main():

    app = QApplication(sys.argv)

    window = KouserFirewall()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
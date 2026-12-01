"""Explainable behaviour checks for KOUSER FIREWALL.

IMPORTANT: These checks produce WARNINGS TO REVIEW, not proof of malware.
Nothing is blocked. Nothing is flagged only because of an application's
name or a port number: every check looks at behaviour that can be
explained in plain English.

Checks (TCP connections only):
    1. many_hosts        - one application talks to very many public hosts
    2. port_scan         - one application hits one host on many ports
    3. burst             - one application opens many new connections at once
    4. new_listener      - a new service listens on all network interfaces
    5. inbound_external  - a public address connected to a local listener
"""

import ipaddress
from datetime import datetime


# ---------------------------------------------------------------
# Thresholds (change these numbers to make checks more/less strict)
# ---------------------------------------------------------------

MANY_REMOTE_HOSTS = 50     # distinct public addresses, one application
PORT_SCAN_PORTS = 15       # distinct ports on ONE remote address
CONNECTION_BURST = 40      # new connections within one 2-second check
MAX_ALERTS = 200           # oldest cleared alerts are dropped beyond this


CHECKS = {
    "many_hosts": {
        "title": "Many remote hosts",
        "severity": "Low",
        "rule": f"One application connected to {MANY_REMOTE_HOSTS}+ "
                f"different public addresses at the same time.",
        "what": "This application is connected to a very large number "
                "of different internet addresses at once.",
        "normal": "Web browsers, torrent/P2P clients, game launchers and "
                  "cloud-sync tools often do this. Review it only if you "
                  "do not recognise the application.",
    },
    "port_scan": {
        "title": "Many ports on one host",
        "severity": "Medium",
        "rule": f"One application connected to the same remote address "
                f"on {PORT_SCAN_PORTS}+ different ports.",
        "what": "This application is connecting to one remote address on "
                "many different ports, which is how port scanners behave.",
        "normal": "Rare for everyday software. Network tools (such as "
                  "nmap or security scanners) and some games or P2P "
                  "software can cause it. Check that you started it.",
    },
    "burst": {
        "title": "Connection burst",
        "severity": "Low",
        "rule": f"One application opened {CONNECTION_BURST}+ new "
                f"connections within a single 2-second check.",
        "what": "This application opened an unusually large number of "
                "new connections in a very short time.",
        "normal": "Loading a busy web page, a download manager or syncing "
                  "many files can do this. Look closer if it keeps "
                  "repeating and you do not recognise the application.",
    },
    "new_listener": {
        "title": "New network listener",
        "severity": "Medium",
        "rule": "An application started listening on all network "
                "interfaces after KOUSER FIREWALL started.",
        "what": "An application began waiting for incoming connections on "
                "all network interfaces, so other devices may be able to "
                "reach it (if the firewall allows).",
        "normal": "Development servers (Node, Python, MySQL), file-sharing "
                  "and remote-desktop tools do this. Check that you "
                  "started it.",
    },
    "inbound_external": {
        "title": "Inbound internet connection",
        "severity": "Medium",
        "rule": "A public internet address is connected to a port that "
                "this PC is listening on.",
        "what": "Someone or something on the internet is connected to a "
                "service running on this PC.",
        "normal": "Expected for services you deliberately expose (remote "
                  "desktop, game servers, P2P). Unexpected if you did "
                  "not set anything up.",
    },
}


def is_public_ip(ip):
    """True for ordinary internet addresses (not local/private)."""

    try:
        return ipaddress.ip_address(str(ip).split("%")[0]).is_global
    except ValueError:
        return False


class ThreatDetector:
    """Runs the behaviour checks on each connection snapshot."""

    def __init__(self):

        self.alerts = {}               # key tuple -> alert dict
        self.previous_keys = None      # connections seen in last scan
        self.baseline_exposed = None   # listeners present at startup
        self.scan_count = 0

    # -----------------------------------------------------------
    # Main entry point
    # -----------------------------------------------------------

    def analyze(self, connections):
        """Analyse one snapshot.

        Returns (new_alerts, changed):
            new_alerts - alerts created by this scan (log these)
            changed    - True if the alert list needs redrawing
        """

        self.scan_count += 1
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        found = {}
        by_pid = {}
        listening_ports = set()
        exposed = {}
        current_keys = set()
        established = []

        for item in connections:

            if str(item.get("protocol", "")).upper() != "TCP":
                continue

            name = str(item.get("process_name", "Unknown"))
            pid = item.get("pid", "N/A")
            status = str(item.get("status", "")).upper()

            local_ip = str(item.get("local_ip", ""))
            local_port = str(item.get("local_port", ""))
            remote_ip = str(item.get("remote_ip", ""))
            remote_port = str(item.get("remote_port", ""))

            if status == "LISTEN":

                listening_ports.add(local_port)

                if local_ip in ("0.0.0.0", "::"):
                    exposed[(name, local_port)] = pid

            elif (
                status in ("ESTABLISHED", "SYN_SENT")
                and remote_ip
                and is_public_ip(remote_ip)
            ):

                entry = by_pid.setdefault(pid, {
                    "name": name,
                    "ips": set(),
                    "ports_by_ip": {},
                    "new": 0,
                })

                entry["ips"].add(remote_ip)
                entry["ports_by_ip"].setdefault(
                    remote_ip, set()
                ).add(remote_port)

                key = (pid, local_ip, local_port, remote_ip, remote_port)
                current_keys.add(key)

                if (
                    self.previous_keys is not None
                    and key not in self.previous_keys
                ):
                    entry["new"] += 1

                if status == "ESTABLISHED":
                    established.append(
                        (name, pid, local_port, remote_ip, remote_port)
                    )

        def add_found(check_id, key_parts, name, pid, details):

            key = (check_id,) + tuple(key_parts)

            if key not in found:
                found[key] = {
                    "check_id": check_id,
                    "process": name,
                    "pid": pid,
                    "details": details,
                }

        # CHECKS 1-3: per application

        for pid, entry in by_pid.items():

            name = entry["name"]

            if len(entry["ips"]) >= MANY_REMOTE_HOSTS:
                add_found(
                    "many_hosts", [name], name, pid,
                    f"{len(entry['ips'])} different public addresses "
                    f"connected at once",
                )

            for ip, ports in entry["ports_by_ip"].items():
                if len(ports) >= PORT_SCAN_PORTS:
                    add_found(
                        "port_scan", [name, ip], name, pid,
                        f"Connecting to {ip} on {len(ports)} "
                        f"different ports",
                    )

            if entry["new"] >= CONNECTION_BURST:
                add_found(
                    "burst", [name], name, pid,
                    f"{entry['new']} new connections in one check",
                )

        # CHECK 4: new listeners (the first scan is only a baseline)

        if self.baseline_exposed is None:
            self.baseline_exposed = set(exposed)
        else:
            for (name, port), pid in exposed.items():
                if (name, port) not in self.baseline_exposed:
                    add_found(
                        "new_listener", [name, port], name, pid,
                        f"Listening on all network interfaces, "
                        f"TCP port {port}",
                    )

        # CHECK 5: public addresses connected to a local listener

        for name, pid, local_port, remote_ip, remote_port in established:
            if local_port in listening_ports:
                add_found(
                    "inbound_external", [name, remote_ip], name, pid,
                    f"{remote_ip}:{remote_port} connected to local "
                    f"port {local_port}",
                )

        self.previous_keys = current_keys

        return self._apply(found, now)

    # -----------------------------------------------------------
    # Alert bookkeeping
    # -----------------------------------------------------------

    def _apply(self, found, now):

        changed = False
        new_alerts = []

        for key, info in found.items():

            alert = self.alerts.get(key)

            if alert is None:

                check = CHECKS[info["check_id"]]

                alert = {
                    "id": "|".join(str(part) for part in key),
                    "check_id": info["check_id"],
                    "title": check["title"],
                    "severity": check["severity"],
                    "process": info["process"],
                    "pid": info["pid"],
                    "details": info["details"],
                    "first_seen": now,
                    "last_seen": now,
                    "active": True,
                }

                self.alerts[key] = alert
                new_alerts.append(alert)
                changed = True

            else:

                if not alert["active"]:
                    alert["active"] = True
                    changed = True

                if alert["details"] != info["details"]:
                    alert["details"] = info["details"]
                    changed = True

                alert["pid"] = info["pid"]
                alert["last_seen"] = now

        for key, alert in self.alerts.items():
            if key not in found and alert["active"]:
                alert["active"] = False
                changed = True

        self._prune()

        return new_alerts, changed

    def _prune(self):

        if len(self.alerts) <= MAX_ALERTS:
            return

        cleared = sorted(
            (a for a in self.alerts.items() if not a[1]["active"]),
            key=lambda pair: pair[1]["last_seen"],
        )

        for key, _ in cleared[: len(self.alerts) - MAX_ALERTS]:
            del self.alerts[key]

    # -----------------------------------------------------------
    # Helpers for the GUI
    # -----------------------------------------------------------

    def active_alerts(self):
        return [a for a in self.alerts.values() if a["active"]]

    def sorted_alerts(self):
        """Active first, then Medium before Low, then newest first."""

        severity_rank = {"Medium": 0, "Low": 1}

        # Newest first, then a stable sort by status and severity
        newest_first = sorted(
            self.alerts.values(),
            key=lambda a: a["last_seen"],
            reverse=True,
        )

        return sorted(
            newest_first,
            key=lambda a: (
                not a["active"],
                severity_rank.get(a["severity"], 2),
            ),
        )


if __name__ == "__main__":

    import time

    from app.monitoring.connection_monitor import ConnectionMonitor

    monitor = ConnectionMonitor()
    detector = ThreatDetector()

    print("\n========== KOUSER FIREWALL ==========")
    print("      THREAT DETECTION SELF-TEST")
    print("=====================================\n")

    for scan in range(1, 4):

        connections = monitor.get_connections()
        new_alerts, _ = detector.analyze(connections)

        print(
            f"Scan {scan}: {len(connections)} connections, "
            f"{len(new_alerts)} new alert(s)"
        )

        for alert in new_alerts:
            print(
                f"  [{alert['severity']}] {alert['title']} - "
                f"{alert['process']} (PID {alert['pid']}): "
                f"{alert['details']}"
            )

        time.sleep(2)

    print("\nActive alerts:", len(detector.active_alerts()))
    print("(No alerts is normal on an ordinary PC.)")
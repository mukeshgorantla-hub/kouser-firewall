
import socket
import psutil


class ConnectionMonitor:
    """Collects active IPv4 and IPv6 network connections."""

    def get_connections(self):
        connections = []

        try:
            active_connections = psutil.net_connections(kind="inet")

            for conn in active_connections:
                # Get local address
                local_ip = ""
                local_port = ""

                if conn.laddr:
                    local_ip = conn.laddr.ip
                    local_port = conn.laddr.port

                # Get remote address
                remote_ip = ""
                remote_port = ""

                if conn.raddr:
                    remote_ip = conn.raddr.ip
                    remote_port = conn.raddr.port

                # Get process details
                pid = conn.pid
                process_name = "Unknown"

                if pid is not None:
                    try:
                        process = psutil.Process(pid)
                        process_name = process.name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        process_name = "Unavailable"

                connections.append({
                    "protocol": (
                        "TCP" if conn.type == socket.SOCK_STREAM
                        else "UDP"
                    ),
                    "local_ip": local_ip,
                    "local_port": local_port,
                    "remote_ip": remote_ip,
                    "remote_port": remote_port,
                    "status": conn.status,
                    "pid": pid if pid is not None else "N/A",
                    "process_name": process_name
                })

        except psutil.AccessDenied:
            print("Access denied. Try running the terminal as Administrator.")

        except Exception as error:
            print(f"Connection monitoring error: {error}")

        return connections


if __name__ == "__main__":
    monitor = ConnectionMonitor()

    print("\n========== KOUSER FIREWALL ==========")
    print("       ACTIVE NETWORK CONNECTIONS")
    print("=====================================\n")

    connections = monitor.get_connections()

    for item in connections:
        print(f"Application : {item['process_name']}")
        print(f"PID         : {item['pid']}")
        print(f"Protocol    : {item['protocol']}")
        print(f"Local       : {item['local_ip']}:{item['local_port']}")
        print(f"Remote      : {item['remote_ip']}:{item['remote_port']}")
        print(f"Status      : {item['status']}")
        print("-------------------------------------")

    print(f"\nTotal connections found: {len(connections)}")

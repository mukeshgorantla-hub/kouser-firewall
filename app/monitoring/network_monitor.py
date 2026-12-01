
import psutil
import time


class NetworkMonitor:

    def __init__(self):
        self.previous_time = time.time()
        self.previous_stats = psutil.net_io_counters()

    def get_network_stats(self):

        current_time = time.time()
        current_stats = psutil.net_io_counters()

        elapsed = max(current_time - self.previous_time, 0.001)

        download_speed = (
            current_stats.bytes_recv - self.previous_stats.bytes_recv
        ) / elapsed

        upload_speed = (
            current_stats.bytes_sent - self.previous_stats.bytes_sent
        ) / elapsed

        self.previous_time = current_time
        self.previous_stats = current_stats

        return {
            "download_speed": max(0, download_speed),
            "upload_speed": max(0, upload_speed),
            "total_received": current_stats.bytes_recv,
            "total_sent": current_stats.bytes_sent,
            "packets_received": current_stats.packets_recv,
            "packets_sent": current_stats.packets_sent,
            "errors_in": current_stats.errin,
            "errors_out": current_stats.errout,
            "drops_in": current_stats.dropin,
            "drops_out": current_stats.dropout,
        }


def format_speed(speed):

    if speed >= 1024 * 1024:
        return f"{speed / (1024 * 1024):.2f} MB/s"

    if speed >= 1024:
        return f"{speed / 1024:.2f} KB/s"

    return f"{speed:.0f} B/s"


if __name__ == "__main__":

    monitor = NetworkMonitor()

    print("======================================")
    print("       KOUSER FIREWALL")
    print("        NETWORK MONITOR")
    print("======================================")

    try:
        while True:

            stats = monitor.get_network_stats()

            print("\nDownload Speed:",
                  format_speed(stats["download_speed"]))

            print("Upload Speed:",
                  format_speed(stats["upload_speed"]))

            print("Total Received:",
                  stats["total_received"], "bytes")

            print("Total Sent:",
                  stats["total_sent"], "bytes")

            print("Incoming Packets:",
                  stats["packets_received"])

            print("Outgoing Packets:",
                  stats["packets_sent"])

            time.sleep(1)

    except KeyboardInterrupt:
        print("\nNetwork monitoring stopped.")

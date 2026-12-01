"""Local activity log for KOUSER FIREWALL (SQLite).

Events are stored on this PC only. The database file lives in
%LOCALAPPDATA%\\KouserFirewall\\ (not inside the project folder), so it
is never synced by OneDrive and never committed to GitHub.
"""

import os
import sqlite3
from datetime import datetime
from pathlib import Path


MAX_LOG_ROWS = 5000        # oldest events are deleted beyond this
PRUNE_EVERY = 100          # check the limit every N new events


def default_database_path():
    """Return the log file path, creating its folder if needed."""

    local_app_data = os.environ.get("LOCALAPPDATA")

    if local_app_data:
        folder = Path(local_app_data) / "KouserFirewall"
    else:
        folder = Path.home() / ".kouser_firewall"

    folder.mkdir(parents=True, exist_ok=True)

    return folder / "activity_logs.db"


class ActivityLogger:
    """Stores and retrieves activity events using SQLite."""

    def __init__(self, db_path=None):

        self.db_path = Path(db_path) if db_path else default_database_path()
        self._writes_since_prune = 0

        self.connection = sqlite3.connect(str(self.db_path))
        self.connection.row_factory = sqlite3.Row

        self._create_table()
        self.prune()

    def _create_table(self):

        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS logs (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                level     TEXT NOT NULL,
                category  TEXT NOT NULL,
                message   TEXT NOT NULL
            )
        """)
        self.connection.commit()

    def log(self, level, category, message):
        """Record one event. Never raises, so logging can't crash the app."""

        try:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            self.connection.execute(
                "INSERT INTO logs (timestamp, level, category, message) "
                "VALUES (?, ?, ?, ?)",
                (timestamp, str(level), str(category), str(message)),
            )
            self.connection.commit()

            self._writes_since_prune += 1

            if self._writes_since_prune >= PRUNE_EVERY:
                self.prune()

        except sqlite3.Error as error:
            print("Activity log error:", error)

    def get_logs(self, limit=500, level=None, search=None):
        """Return recent events, newest first."""

        query = (
            "SELECT id, timestamp, level, category, message FROM logs"
        )
        conditions = []
        params = []

        if level:
            conditions.append("level = ?")
            params.append(level)

        if search:
            conditions.append("(message LIKE ? OR category LIKE ?)")
            params.extend([f"%{search}%", f"%{search}%"])

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += " ORDER BY id DESC LIMIT ?"
        params.append(int(limit))

        try:
            return self.connection.execute(query, params).fetchall()
        except sqlite3.Error as error:
            print("Activity log error:", error)
            return []

    def count(self):
        """Return the total number of stored events."""

        try:
            row = self.connection.execute(
                "SELECT COUNT(*) FROM logs"
            ).fetchone()
            return row[0]
        except sqlite3.Error:
            return 0

    def prune(self):
        """Delete the oldest events beyond MAX_LOG_ROWS."""

        try:
            self.connection.execute(
                "DELETE FROM logs WHERE id <= "
                "(SELECT MAX(id) FROM logs) - ?",
                (MAX_LOG_ROWS,),
            )
            self.connection.commit()
            self._writes_since_prune = 0
        except sqlite3.Error as error:
            print("Activity log error:", error)

    def clear(self):
        """Delete every stored event."""

        try:
            self.connection.execute("DELETE FROM logs")
            self.connection.commit()
        except sqlite3.Error as error:
            print("Activity log error:", error)

    def close(self):

        try:
            self.connection.close()
        except sqlite3.Error:
            pass


if __name__ == "__main__":

    logger = ActivityLogger()
    logger.log("INFO", "System", "Activity log self-test")

    print("\n========== KOUSER FIREWALL ==========")
    print("            ACTIVITY LOG TEST")
    print("=====================================\n")
    print("Log file:", logger.db_path)
    print("Total events:", logger.count(), "\n")

    for row in logger.get_logs(limit=5):
        print(
            row["timestamp"], "|", row["level"], "|",
            row["category"], "|", row["message"],
        )

    logger.close()
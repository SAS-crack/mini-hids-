from __future__ import annotations
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any

SCHEMA = """CREATE TABLE IF NOT EXISTS events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, category TEXT NOT NULL,
 severity TEXT NOT NULL, title TEXT NOT NULL, details TEXT NOT NULL, source TEXT NOT NULL,
 acknowledged INTEGER NOT NULL DEFAULT 0
); CREATE TABLE IF NOT EXISTS processes (
 id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, snapshot_id TEXT, pid INTEGER, name TEXT,
 username TEXT, cpu_percent REAL, raw_cpu_percent REAL, memory_percent REAL, status TEXT, exe TEXT
);"""

class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path); self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.executescript(SCHEMA)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
            if "acknowledged" not in columns:
                conn.execute("ALTER TABLE events ADD COLUMN acknowledged INTEGER NOT NULL DEFAULT 0")
            process_columns = {row[1] for row in conn.execute("PRAGMA table_info(processes)")}
            if "snapshot_id" not in process_columns:
                conn.execute("ALTER TABLE processes ADD COLUMN snapshot_id TEXT")
            if "raw_cpu_percent" not in process_columns:
                conn.execute("ALTER TABLE processes ADD COLUMN raw_cpu_percent REAL")
    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path)
        try:
            yield connection
        finally:
            connection.commit()
            connection.close()
    def add_event(self, category, severity, title, details, source="system"):
        with self.connect() as c:
            duplicate = c.execute("SELECT 1 FROM events WHERE category=? AND title=? AND details=? AND timestamp >= datetime('now','-10 seconds') LIMIT 1", (category, title, details)).fetchone()
            if not duplicate:
                c.execute("INSERT INTO events(timestamp,category,severity,title,details,source) VALUES(datetime('now'),?,?,?,?,?)", (category,severity,title,details,source))
    def add_processes(self, rows: list[dict[str, Any]], snapshot_id: str | None = None):
        with self.connect() as c:
            c.executemany("INSERT INTO processes(timestamp,snapshot_id,pid,name,username,cpu_percent,raw_cpu_percent,memory_percent,status,exe) VALUES(datetime('now'),?,?,?,?,?,?,?,?,?)", [(snapshot_id, r.get("pid"),r.get("name"),r.get("username"),r.get("cpu_percent"),r.get("raw_cpu_percent"),r.get("memory_percent"),r.get("status"),r.get("exe")) for r in rows])
    def recent_events(self, limit=100):
        with self.connect() as c: return c.execute("SELECT timestamp,category,severity,title,details,source FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    def event_records(self, limit=100, severity="ALL", acknowledged="ALL"):
        query = "SELECT id,timestamp,category,severity,title,details,source,acknowledged FROM events WHERE 1=1"
        params = []
        if severity != "ALL": query += " AND severity=?"; params.append(severity)
        if acknowledged != "ALL": query += " AND acknowledged=?"; params.append(1 if acknowledged == "Acknowledged" else 0)
        query += " ORDER BY id DESC LIMIT ?"; params.append(limit)
        with self.connect() as c:
            return c.execute(query, params).fetchall()
    def acknowledge_event(self, event_id):
        with self.connect() as c: c.execute("UPDATE events SET acknowledged=1 WHERE id=?", (event_id,))
    def clear_events(self):
        with self.connect() as c: c.execute("DELETE FROM events")
    def latest_processes(self, limit=200):
        with self.connect() as c:
            return c.execute("SELECT pid,name,username,cpu_percent,memory_percent,status,exe FROM processes WHERE snapshot_id = (SELECT snapshot_id FROM processes WHERE snapshot_id IS NOT NULL ORDER BY id DESC LIMIT 1) ORDER BY cpu_percent DESC LIMIT ?", (limit,)).fetchall()


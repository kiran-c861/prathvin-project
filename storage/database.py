import sqlite3
import threading
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'threats.db')


class Database:
    _instance = None
    _lock = threading.Lock()

    def __init__(self):
        self.conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._conn_lock = threading.Lock()
        self._init_tables()

    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    def _init_tables(self):
        with self._conn_lock:
            self.conn.executescript("""
                CREATE TABLE IF NOT EXISTS threats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    threat_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    source TEXT,
                    description TEXT,
                    recommendation TEXT,
                    raw_data TEXT,
                    prevented INTEGER DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS prevention_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    threat_id INTEGER,
                    action_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    outcome TEXT,
                    automated INTEGER DEFAULT 0,
                    reversed INTEGER DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS baseline_data (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    cpu_percent REAL,
                    memory_percent REAL,
                    net_connections INTEGER,
                    process_count INTEGER,
                    bytes_sent REAL,
                    bytes_recv REAL
                );
                CREATE INDEX IF NOT EXISTS idx_threats_ts ON threats(timestamp);
                CREATE INDEX IF NOT EXISTS idx_threats_sev ON threats(severity);
            """)
            self.conn.commit()

    def insert_threat(self, threat_type, severity, confidence, source, description, recommendation, raw_data=''):
        with self._conn_lock:
            cur = self.conn.execute(
                "INSERT INTO threats (timestamp,threat_type,severity,confidence,source,description,recommendation,raw_data) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (datetime.now().isoformat(), threat_type, severity, confidence, source, description, recommendation, str(raw_data))
            )
            self.conn.commit()
            return cur.lastrowid

    def insert_prevention_action(self, threat_id, action_type, target, outcome, automated=False):
        with self._conn_lock:
            cur = self.conn.execute(
                "INSERT INTO prevention_actions (timestamp,threat_id,action_type,target,outcome,automated) VALUES (?,?,?,?,?,?)",
                (datetime.now().isoformat(), threat_id, action_type, target, outcome, 1 if automated else 0)
            )
            self.conn.commit()
            return cur.lastrowid

    def get_threats(self, limit=200):
        with self._conn_lock:
            rows = self.conn.execute("SELECT * FROM threats ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def get_prevention_actions(self, limit=100):
        with self._conn_lock:
            rows = self.conn.execute("SELECT * FROM prevention_actions ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def get_threat_stats(self):
        with self._conn_lock:
            rows = self.conn.execute("SELECT severity, COUNT(*) as cnt FROM threats GROUP BY severity").fetchall()
            stats = {r['severity']: r['cnt'] for r in rows}
            total = self.conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
            stats['total'] = total
            return stats

    def get_recent_threat_counts(self, hours=24):
        with self._conn_lock:
            rows = self.conn.execute(
                "SELECT strftime('%H', timestamp) as hr, COUNT(*) as cnt FROM threats "
                "WHERE timestamp >= datetime('now', ?) GROUP BY hr ORDER BY hr",
                (f'-{hours} hours',)
            ).fetchall()
            return [dict(r) for r in rows]

    def insert_baseline(self, cpu, memory, net_conn, proc_count, bytes_sent, bytes_recv):
        with self._conn_lock:
            self.conn.execute(
                "INSERT INTO baseline_data (timestamp,cpu_percent,memory_percent,net_connections,process_count,bytes_sent,bytes_recv) "
                "VALUES (?,?,?,?,?,?,?)",
                (datetime.now().isoformat(), cpu, memory, net_conn, proc_count, bytes_sent, bytes_recv)
            )
            self.conn.commit()

    def mark_action_reversed(self, action_id):
        with self._conn_lock:
            self.conn.execute("UPDATE prevention_actions SET reversed=1 WHERE id=?", (action_id,))
            self.conn.commit()

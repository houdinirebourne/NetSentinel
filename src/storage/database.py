"""
NetSentinel — SQLite Database Manager
========================================
Persistent storage for network traffic data, training records, and alerts.

Tables:
    - training_data:  Baseline normal traffic used to train the model
    - connections:    Live traffic captured during operation (with anomaly scores)
    - alerts:         Detected attacks and mitigation actions

Thread-safe via WAL mode and connection-per-thread pattern.
"""

import logging
import os
import sqlite3
import threading
from datetime import datetime
from typing import Optional

logger = logging.getLogger("netsentinel.storage.database")


class DatabaseManager:
    """
    SQLite database manager for persistent network traffic storage.

    Uses WAL (Write-Ahead Logging) mode for concurrent read/write access
    from multiple threads (monitor, worker, dashboard).
    """

    def __init__(self, db_path: str = "netsentinel.db"):
        """
        Initialize the database manager.

        Args:
            db_path: Path to the SQLite database file.
        """
        self.db_path = db_path
        self._local = threading.local()
        self._init_database()
        logger.info(f"Database initialized: {self.db_path}")

    def _get_connection(self) -> sqlite3.Connection:
        """Get a thread-local database connection."""
        if not hasattr(self._local, "connection") or self._local.connection is None:
            conn = sqlite3.connect(self.db_path, timeout=10)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.row_factory = sqlite3.Row
            self._local.connection = conn
        return self._local.connection

    def _init_database(self):
        """Create tables if they don't exist."""
        conn = self._get_connection()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS training_data (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL,
                source_ip TEXT,
                source_port INTEGER,
                dest_ip TEXT,
                dest_port INTEGER,
                protocol TEXT,
                service TEXT,
                duration REAL,
                orig_bytes INTEGER,
                resp_bytes INTEGER,
                conn_state TEXT,
                orig_pkts INTEGER,
                resp_pkts INTEGER,
                missed_bytes INTEGER,
                label TEXT DEFAULT 'normal',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS connections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL,
                uid TEXT,
                source_ip TEXT,
                source_port INTEGER,
                dest_ip TEXT,
                dest_port INTEGER,
                protocol TEXT,
                service TEXT,
                duration REAL,
                orig_bytes INTEGER,
                resp_bytes INTEGER,
                conn_state TEXT,
                orig_pkts INTEGER,
                resp_pkts INTEGER,
                missed_bytes INTEGER,
                anomaly_score REAL,
                is_anomaly BOOLEAN,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                source_ip TEXT,
                dest_port INTEGER,
                protocol TEXT,
                anomaly_score REAL,
                anomaly_count INTEGER,
                action TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );

            CREATE INDEX IF NOT EXISTS idx_connections_source_ip
                ON connections(source_ip);
            CREATE INDEX IF NOT EXISTS idx_connections_timestamp
                ON connections(timestamp);
            CREATE INDEX IF NOT EXISTS idx_connections_is_anomaly
                ON connections(is_anomaly);
            CREATE INDEX IF NOT EXISTS idx_alerts_source_ip
                ON alerts(source_ip);
        """)
        conn.commit()

    # ─── Training Data ────────────────────────────────────────────

    def save_training_record(self, record: dict):
        """Save a single training data record."""
        conn = self._get_connection()
        conn.execute("""
            INSERT INTO training_data
                (timestamp, source_ip, source_port, dest_ip, dest_port,
                 protocol, service, duration, orig_bytes, resp_bytes,
                 conn_state, orig_pkts, resp_pkts, missed_bytes, label)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            float(record.get("ts", 0)),
            record.get("id.orig_h", ""),
            int(record.get("id.orig_p", 0)),
            record.get("id.resp_h", ""),
            int(record.get("id.resp_p", 0)),
            record.get("proto", ""),
            record.get("service", ""),
            float(record.get("duration", 0)),
            int(record.get("orig_bytes", 0)),
            int(record.get("resp_bytes", 0)),
            record.get("conn_state", ""),
            int(record.get("orig_pkts", 0)),
            int(record.get("resp_pkts", 0)),
            int(record.get("missed_bytes", 0)),
            record.get("label", "normal"),
        ))
        conn.commit()

    def save_training_batch(self, records: list[dict]):
        """Save a batch of training records efficiently."""
        conn = self._get_connection()
        data = []
        for r in records:
            data.append((
                float(r.get("ts", 0)),
                r.get("id.orig_h", ""),
                int(r.get("id.orig_p", 0)),
                r.get("id.resp_h", ""),
                int(r.get("id.resp_p", 0)),
                r.get("proto", ""),
                r.get("service", ""),
                float(r.get("duration", 0)),
                int(r.get("orig_bytes", 0)),
                int(r.get("resp_bytes", 0)),
                r.get("conn_state", ""),
                int(r.get("orig_pkts", 0)),
                int(r.get("resp_pkts", 0)),
                int(r.get("missed_bytes", 0)),
                r.get("label", "normal"),
            ))
        conn.executemany("""
            INSERT INTO training_data
                (timestamp, source_ip, source_port, dest_ip, dest_port,
                 protocol, service, duration, orig_bytes, resp_bytes,
                 conn_state, orig_pkts, resp_pkts, missed_bytes, label)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, data)
        conn.commit()
        logger.info(f"Saved {len(data)} training records to database")

    def get_training_data_count(self) -> int:
        """Get the number of training records."""
        conn = self._get_connection()
        row = conn.execute("SELECT COUNT(*) FROM training_data").fetchone()
        return row[0]

    # ─── Live Connections ─────────────────────────────────────────

    def save_connection(self, record: dict, anomaly_score: float,
                        is_anomaly: bool):
        """Save a live connection with its anomaly analysis result."""
        conn = self._get_connection()
        conn.execute("""
            INSERT INTO connections
                (timestamp, uid, source_ip, source_port, dest_ip, dest_port,
                 protocol, service, duration, orig_bytes, resp_bytes,
                 conn_state, orig_pkts, resp_pkts, missed_bytes,
                 anomaly_score, is_anomaly)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            float(record.get("ts", 0)),
            record.get("uid", ""),
            record.get("id.orig_h", ""),
            int(record.get("id.orig_p", 0)),
            record.get("id.resp_h", ""),
            int(record.get("id.resp_p", 0)),
            record.get("proto", ""),
            record.get("service", ""),
            float(record.get("duration", 0)),
            int(record.get("orig_bytes", 0)),
            int(record.get("resp_bytes", 0)),
            record.get("conn_state", ""),
            int(record.get("orig_pkts", 0)),
            int(record.get("resp_pkts", 0)),
            int(record.get("missed_bytes", 0)),
            anomaly_score,
            is_anomaly,
        ))
        conn.commit()

    def save_connection_batch(self, records: list[tuple]):
        """
        Save a batch of connections efficiently.

        Args:
            records: List of (record_dict, anomaly_score, is_anomaly) tuples.
        """
        conn = self._get_connection()
        data = []
        for record, score, is_anom in records:
            data.append((
                float(record.get("ts", 0)),
                record.get("uid", ""),
                record.get("id.orig_h", ""),
                int(record.get("id.orig_p", 0)),
                record.get("id.resp_h", ""),
                int(record.get("id.resp_p", 0)),
                record.get("proto", ""),
                record.get("service", ""),
                float(record.get("duration", 0)),
                int(record.get("orig_bytes", 0)),
                int(record.get("resp_bytes", 0)),
                record.get("conn_state", ""),
                int(record.get("orig_pkts", 0)),
                int(record.get("resp_pkts", 0)),
                int(record.get("missed_bytes", 0)),
                score,
                is_anom,
            ))
        conn.executemany("""
            INSERT INTO connections
                (timestamp, uid, source_ip, source_port, dest_ip, dest_port,
                 protocol, service, duration, orig_bytes, resp_bytes,
                 conn_state, orig_pkts, resp_pkts, missed_bytes,
                 anomaly_score, is_anomaly)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, data)
        conn.commit()

    def get_connection_count(self) -> int:
        """Get the total number of live connection records."""
        conn = self._get_connection()
        row = conn.execute("SELECT COUNT(*) FROM connections").fetchone()
        return row[0]

    def get_recent_connections(self, limit: int = 100) -> list[dict]:
        """Get the most recent connections."""
        conn = self._get_connection()
        rows = conn.execute("""
            SELECT * FROM connections
            ORDER BY id DESC LIMIT ?
        """, (limit,)).fetchall()
        return [dict(r) for r in rows]

    def get_anomaly_stats(self) -> dict:
        """Get anomaly statistics."""
        conn = self._get_connection()
        total = conn.execute("SELECT COUNT(*) FROM connections").fetchone()[0]
        anomalies = conn.execute(
            "SELECT COUNT(*) FROM connections WHERE is_anomaly = 1"
        ).fetchone()[0]
        return {
            "total": total,
            "anomalies": anomalies,
            "normal": total - anomalies,
            "anomaly_rate": anomalies / total if total > 0 else 0,
        }

    def get_protocol_distribution(self) -> list[dict]:
        """Get protocol distribution for charts."""
        conn = self._get_connection()
        rows = conn.execute("""
            SELECT protocol, COUNT(*) as count
            FROM connections
            GROUP BY protocol
            ORDER BY count DESC
        """).fetchall()
        return [dict(r) for r in rows]

    def get_traffic_timeline(self, bucket_seconds: int = 10) -> list[dict]:
        """
        Get traffic counts bucketed by time for timeline charts.

        Args:
            bucket_seconds: Time bucket size in seconds.
        """
        conn = self._get_connection()
        rows = conn.execute("""
            SELECT
                CAST(timestamp / ? AS INTEGER) * ? AS time_bucket,
                COUNT(*) AS total,
                SUM(CASE WHEN is_anomaly = 1 THEN 1 ELSE 0 END) AS anomalies
            FROM connections
            GROUP BY time_bucket
            ORDER BY time_bucket
        """, (bucket_seconds, bucket_seconds)).fetchall()
        return [dict(r) for r in rows]

    def get_top_source_ips(self, limit: int = 10) -> list[dict]:
        """Get top source IPs by connection count."""
        conn = self._get_connection()
        rows = conn.execute("""
            SELECT
                source_ip,
                COUNT(*) AS total_connections,
                SUM(CASE WHEN is_anomaly = 1 THEN 1 ELSE 0 END) AS anomaly_count,
                ROUND(AVG(anomaly_score), 4) AS avg_score
            FROM connections
            GROUP BY source_ip
            ORDER BY total_connections DESC
            LIMIT ?
        """, (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ─── Alerts ───────────────────────────────────────────────────

    def save_alert(self, source_ip: str, dest_port: int, protocol: str,
                   anomaly_score: float, anomaly_count: int,
                   action: str = "BLOCK"):
        """Save an alert record."""
        conn = self._get_connection()
        conn.execute("""
            INSERT INTO alerts
                (timestamp, source_ip, dest_port, protocol,
                 anomaly_score, anomaly_count, action)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            source_ip,
            dest_port,
            protocol,
            anomaly_score,
            anomaly_count,
            action,
        ))
        conn.commit()
        logger.info(f"Alert saved to database: {source_ip} ({action})")

    def get_alerts(self, limit: int = 50) -> list[dict]:
        """Get recent alerts."""
        conn = self._get_connection()
        rows = conn.execute("""
            SELECT * FROM alerts
            ORDER BY id DESC LIMIT ?
        """, (limit,)).fetchall()
        return [dict(r) for r in rows]

    def get_alert_count(self) -> int:
        """Get total alert count."""
        conn = self._get_connection()
        return conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

    # ─── Utilities ────────────────────────────────────────────────

    def clear_live_data(self):
        """Clear live connections and alerts (keeps training data)."""
        conn = self._get_connection()
        conn.execute("DELETE FROM connections")
        conn.execute("DELETE FROM alerts")
        conn.commit()
        logger.info("Cleared live connections and alerts from database")

    def clear_all(self):
        """Clear all data including training data."""
        conn = self._get_connection()
        conn.execute("DELETE FROM training_data")
        conn.execute("DELETE FROM connections")
        conn.execute("DELETE FROM alerts")
        conn.commit()
        logger.info("Cleared ALL data from database")

    def get_summary(self) -> dict:
        """Get a summary of all database contents."""
        conn = self._get_connection()
        return {
            "training_records": conn.execute(
                "SELECT COUNT(*) FROM training_data"
            ).fetchone()[0],
            "live_connections": conn.execute(
                "SELECT COUNT(*) FROM connections"
            ).fetchone()[0],
            "alerts": conn.execute(
                "SELECT COUNT(*) FROM alerts"
            ).fetchone()[0],
            "db_path": self.db_path,
            "db_size_mb": round(
                os.path.getsize(self.db_path) / (1024 * 1024), 2
            ) if os.path.exists(self.db_path) else 0,
        }

    def close(self):
        """Close the thread-local connection."""
        if hasattr(self._local, "connection") and self._local.connection:
            self._local.connection.close()
            self._local.connection = None

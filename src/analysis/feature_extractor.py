"""
NetSentinel — Feature Extractor (v2 — Window-Based)
======================================================
Transforms raw Zeek connection records into numerical feature vectors
suitable for Isolation Forest inference.

v2 Enhancement: Added ConnectionTracker for time-window behavioral features.
A single port scan packet looks normal. But 50 connections to different ports
from the same IP in 10 seconds? That's clearly anomalous.

Feature Vector (16 dimensions):
    PER-CONNECTION (11):
        duration, orig_bytes, resp_bytes, orig_pkts, resp_pkts, missed_bytes,
        proto_tcp, proto_udp, proto_icmp, bytes_ratio, pkt_ratio

    WINDOW-BASED BEHAVIORAL (5):
        unique_dst_ports_60s  — How many different ports did this IP touch?
        conn_count_60s        — How many connections from this IP recently?
        conn_rate_10s         — Connections per second in the last 10s
        avg_duration_60s      — Average connection duration from this IP
        failed_conn_ratio_60s — Ratio of failed (0 resp_bytes) connections
"""

import logging
import time
import threading
from collections import defaultdict
from typing import Optional

import numpy as np
import yaml

logger = logging.getLogger("netsentinel.analysis.features")

# Supported protocols for one-hot encoding
PROTOCOL_MAP = {"tcp": 0, "udp": 1, "icmp": 2}

# Zeek connection state severity mapping (ordinal encoding)
CONN_STATE_MAP = {
    "S0": 0,    # Connection attempt seen, no reply
    "S1": 1,    # Connection established, not terminated
    "SF": 2,    # Normal establishment and termination
    "REJ": 3,   # Connection rejected
    "S2": 4,    # Connection established, close attempt by originator
    "S3": 5,    # Connection established, close attempt by responder
    "RSTO": 6,  # Connection established, originator aborted (RST)
    "RSTR": 7,  # Established, responder aborted
    "RSTOS0": 8,  # Originator sent SYN then RST, no SYN-ACK
    "RSTRH": 9,   # Responder sent RST, no SYN
    "SH": 10,   # Originator sent SYN then FIN, no SYN-ACK
    "SHR": 11,  # Responder sent SYN-ACK then FIN, no reply
    "OTH": 12,  # No SYN, not established
}


class ConnectionTracker:
    """
    Maintains a sliding time-window of recent connections per source IP.

    This enables behavioral analysis: instead of looking at one packet,
    we look at "what has this IP been doing in the last 60 seconds?"

    A port scanner hitting 50 different ports in 10 seconds will have:
        - unique_dst_ports_60s = 50  (vs normal ~2-3)
        - conn_count_60s = 50        (vs normal ~5-10)
        - conn_rate_10s = 5.0        (vs normal ~0.5)
        - avg_duration_60s ≈ 0.001   (vs normal ~1-5s)
        - failed_conn_ratio ≈ 0.9    (vs normal ~0.05)
    """

    def __init__(self, window_seconds: int = 60):
        self.window_seconds = window_seconds
        # {source_ip: [(timestamp, dest_port, duration, resp_bytes), ...]}
        self._history: dict[str, list[tuple]] = defaultdict(list)
        self._lock = threading.Lock()

    def record_connection(
        self,
        source_ip: str,
        dest_port: int,
        duration: float,
        resp_bytes: float,
        timestamp: Optional[float] = None,
    ):
        """Record a connection for behavioral tracking."""
        ts = timestamp or time.time()
        with self._lock:
            self._history[source_ip].append((ts, dest_port, duration, resp_bytes))
            # Prune old entries
            self._prune(source_ip, ts)

    def _prune(self, source_ip: str, current_time: float):
        """Remove entries older than the window."""
        cutoff = current_time - self.window_seconds
        self._history[source_ip] = [
            entry for entry in self._history[source_ip]
            if entry[0] >= cutoff
        ]
        # Clean up empty entries
        if not self._history[source_ip]:
            del self._history[source_ip]

    def get_window_features(
        self,
        source_ip: str,
        current_time: Optional[float] = None,
    ) -> dict:
        """
        Compute behavioral features for a source IP based on recent history.

        Returns dict with 5 window features.
        """
        ts = current_time or time.time()

        with self._lock:
            self._prune(source_ip, ts)
            entries = self._history.get(source_ip, [])

        if not entries:
            return {
                "unique_dst_ports_60s": 1.0,
                "conn_count_60s": 1.0,
                "conn_rate_10s": 0.0,
                "avg_duration_60s": 0.0,
                "failed_conn_ratio_60s": 0.0,
            }

        # Unique destination ports in window
        unique_ports = len(set(entry[1] for entry in entries))

        # Total connection count in window
        conn_count = len(entries)

        # Connection rate in last 10 seconds
        cutoff_10s = ts - 10.0
        recent_10s = [e for e in entries if e[0] >= cutoff_10s]
        conn_rate_10s = len(recent_10s) / 10.0

        # Average duration
        durations = [entry[2] for entry in entries]
        avg_duration = sum(durations) / len(durations) if durations else 0.0

        # Failed connection ratio (0 response bytes = likely failed)
        failed = sum(1 for entry in entries if entry[3] <= 0)
        failed_ratio = failed / len(entries) if entries else 0.0

        return {
            "unique_dst_ports_60s": float(unique_ports),
            "conn_count_60s": float(conn_count),
            "conn_rate_10s": conn_rate_10s,
            "avg_duration_60s": avg_duration,
            "failed_conn_ratio_60s": failed_ratio,
        }

    def clear(self):
        """Clear all tracking history."""
        with self._lock:
            self._history.clear()


class FeatureExtractor:
    """
    Extracts and engineers numerical features from Zeek connection records.

    Uses both per-connection features (packet sizes, durations) and
    window-based behavioral features (connection patterns over time).
    """

    # Window feature names (order matters — must match vector output)
    WINDOW_FEATURE_NAMES = [
        "unique_dst_ports_60s",
        "conn_count_60s",
        "conn_rate_10s",
        "avg_duration_60s",
        "failed_conn_ratio_60s",
    ]

    def __init__(self, config_path: str = "config.yaml", enable_tracking: bool = True):
        """
        Args:
            config_path: Path to config.yaml.
            enable_tracking: If True, uses ConnectionTracker for window features.
                             Set False for training with static CSV data.
        """
        with open(config_path, "r") as f:
            self.config = yaml.safe_load(f)

        feature_config = self.config.get("features", {})
        self.numerical_fields = feature_config.get("numerical", [
            "duration", "orig_bytes", "resp_bytes",
            "orig_pkts", "resp_pkts", "missed_bytes"
        ])

        self.enable_tracking = enable_tracking
        self.tracker = ConnectionTracker(window_seconds=60) if enable_tracking else None

        self.feature_names = self._build_feature_names()

    def _build_feature_names(self) -> list[str]:
        """Build ordered list of feature names matching the output vector."""
        names = list(self.numerical_fields)
        names.extend(["proto_tcp", "proto_udp", "proto_icmp"])
        names.extend(["bytes_ratio", "pkt_ratio"])
        names.extend(self.WINDOW_FEATURE_NAMES)
        return names

    @staticmethod
    def _safe_numeric(value, default: float = 0.0) -> float:
        """Safely convert a value to float, handling None and strings."""
        if value is None or value == "" or value == "None":
            return default
        try:
            return float(value)
        except (ValueError, TypeError):
            return default

    @staticmethod
    def _compute_bytes_ratio(orig_bytes: float, resp_bytes: float) -> float:
        """
        Compute the ratio of sent to received bytes.
        High ratio may indicate scanning or DoS.
        """
        return orig_bytes / (resp_bytes + 1.0)

    @staticmethod
    def _compute_pkt_ratio(orig_pkts: float, resp_pkts: float) -> float:
        """
        Compute the ratio of sent to received packets.
        Abnormal ratios indicate potential port scanning or flooding.
        """
        return orig_pkts / (resp_pkts + 1.0)

    def extract(self, record: dict, window_features: Optional[dict] = None) -> Optional[np.ndarray]:
        """
        Extract a feature vector from a single Zeek connection record.

        Args:
            record: Dictionary with Zeek conn.log fields.
            window_features: Pre-computed window features (for batch/training).
                             If None and tracking is enabled, computed from tracker.

        Returns:
            NumPy array of shape (16,) or None if extraction fails.
        """
        try:
            features = []

            # --- Numerical Features (6) ---
            numeric_values = {}
            for field in self.numerical_fields:
                val = self._safe_numeric(record.get(field))
                numeric_values[field] = val
                features.append(val)

            # --- Protocol One-Hot Encoding (3) ---
            proto = str(record.get("proto", "")).lower()
            proto_vec = [0.0, 0.0, 0.0]  # [tcp, udp, icmp]
            if proto in PROTOCOL_MAP:
                proto_vec[PROTOCOL_MAP[proto]] = 1.0
            features.extend(proto_vec)

            # --- Derived Features (2) ---
            orig_bytes = numeric_values.get("orig_bytes", 0.0)
            resp_bytes = numeric_values.get("resp_bytes", 0.0)
            orig_pkts = numeric_values.get("orig_pkts", 0.0)
            resp_pkts = numeric_values.get("resp_pkts", 0.0)

            features.append(self._compute_bytes_ratio(orig_bytes, resp_bytes))
            features.append(self._compute_pkt_ratio(orig_pkts, resp_pkts))

            # --- Window-Based Behavioral Features (5) ---
            if window_features:
                # Use pre-supplied window features (training/batch mode)
                for name in self.WINDOW_FEATURE_NAMES:
                    features.append(float(window_features.get(name, 0.0)))
            elif self.tracker:
                # Compute from live tracker
                source_ip = str(record.get("id.orig_h", "unknown"))
                dest_port = int(self._safe_numeric(record.get("id.resp_p", 0)))
                duration = numeric_values.get("duration", 0.0)
                ts = self._safe_numeric(record.get("ts"))

                # Record this connection
                self.tracker.record_connection(
                    source_ip, dest_port, duration, resp_bytes,
                    timestamp=ts if ts > 0 else None,
                )

                # Get window features
                wf = self.tracker.get_window_features(
                    source_ip,
                    current_time=ts if ts > 0 else None,
                )
                for name in self.WINDOW_FEATURE_NAMES:
                    features.append(wf[name])
            else:
                # No tracking — fill with neutral defaults
                features.extend([1.0, 1.0, 0.0, 0.0, 0.0])

            return np.array(features, dtype=np.float64)

        except Exception as e:
            logger.error(f"Feature extraction failed: {e}", exc_info=True)
            return None

    def extract_batch(self, records: list[dict]) -> Optional[np.ndarray]:
        """
        Extract feature vectors from a batch of records.

        Args:
            records: List of Zeek connection record dictionaries.

        Returns:
            NumPy array of shape (N, 16) or None if no valid records.
        """
        vectors = []
        for record in records:
            vec = self.extract(record)
            if vec is not None:
                vectors.append(vec)

        if not vectors:
            return None

        return np.vstack(vectors)

    def get_feature_names(self) -> list[str]:
        """Return ordered list of feature names matching the vector columns."""
        return self.feature_names.copy()

"""
NetSentinel — Analysis Worker
================================
Main processing loop that connects the pipeline stages:
    Redis (stream:connections) → Feature Extraction → Isolation Forest → Alerts

This is the "brain" of the N-IPS system — consuming raw connection data,
running ML inference, and triggering mitigation when anomalies are detected.

Anomaly detection uses IP-based rate tracking:
    - Each connection is scored by the Isolation Forest model
    - Per-IP anomaly counts are tracked in a sliding time window
    - Alerts are ONLY triggered when an IP exceeds the anomaly rate threshold
    - This filters sporadic false positives while catching sustained attacks
"""

import json
import logging
import time
import threading
from collections import defaultdict
from typing import Optional, Callable

import redis
import yaml

from src.analysis.feature_extractor import FeatureExtractor
from src.analysis.anomaly_detector import AnomalyDetector
from src.storage.database import DatabaseManager

logger = logging.getLogger("netsentinel.analysis.worker")


class AnalysisWorker:
    """
    Consumes connection records from Redis, runs ML inference,
    and publishes alerts for detected anomalies.
    """

    def __init__(
        self,
        config_path: str = "config.yaml",
        on_anomaly: Optional[Callable] = None,
    ):
        """
        Initialize the analysis worker.

        Args:
            config_path: Path to config.yaml.
            on_anomaly: Optional callback function invoked when an anomaly
                        is detected. Receives (record, prediction) as args.
        """
        with open(config_path, "r") as f:
            self.config = yaml.safe_load(f)

        # Redis settings
        redis_config = self.config.get("redis", {})
        self.redis_client = redis.Redis(
            host=redis_config.get("host", "127.0.0.1"),
            port=redis_config.get("port", 6379),
            password=redis_config.get("password", "") or None,
            decode_responses=True,
        )
        self.stream_connections = redis_config.get("stream_connections", "stream:connections")
        self.stream_alerts = redis_config.get("stream_alerts", "stream:alerts")
        self.max_stream_length = redis_config.get("max_stream_length", 10000)

        # ML components
        self.feature_extractor = FeatureExtractor(config_path)
        self.anomaly_detector = AnomalyDetector(config_path)
        self.db = DatabaseManager()

        # Callback for mitigation layer
        self.on_anomaly = on_anomaly

        # Consumer state
        self._consumer_group = "netsentinel-workers"
        self._consumer_name = "worker-1"
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._last_id = "0-0"

        # IP-based anomaly rate tracking
        # Key: source_ip, Value: list of timestamps when label was -1
        self._ip_anomaly_tracker: dict[str, list[float]] = defaultdict(list)
        self._anomaly_window = 60       # seconds — sliding window for counting
        self._anomaly_rate_threshold = 50  # min anomalies in window to trigger alert
        self._alerted_ips: dict[str, float] = {}  # IP → last alert time (cooldown)
        self._alert_cooldown = 30        # seconds — don't re-alert same IP within this

        # Statistics
        self.stats = {
            "connections_processed": 0,
            "anomalies_detected": 0,
            "alerts_triggered": 0,
            "normals_detected": 0,
            "errors": 0,
        }

    def _ensure_consumer_group(self):
        """Create the Redis consumer group if it doesn't exist."""
        try:
            self.redis_client.xgroup_create(
                self.stream_connections,
                self._consumer_group,
                id="0",
                mkstream=True,
            )
            logger.info(f"Created consumer group: {self._consumer_group}")
        except redis.ResponseError as e:
            if "BUSYGROUP" in str(e):
                logger.debug("Consumer group already exists")
            else:
                raise

    def _publish_alert(self, record: dict, prediction: dict):
        """
        Publish an anomaly alert to the alerts Redis Stream.

        Args:
            record: Original Zeek connection record.
            prediction: ML prediction result.
        """
        try:
            alert = {
                "source_ip": str(record.get("id.orig_h", "unknown")),
                "source_port": str(record.get("id.orig_p", "")),
                "dest_ip": str(record.get("id.resp_h", "")),
                "dest_port": str(record.get("id.resp_p", "")),
                "proto": str(record.get("proto", "")),
                "anomaly_score": str(prediction.get("anomaly_score", 0)),
                "confidence": str(prediction.get("confidence", 0)),
                "classification": prediction.get("classification", "UNKNOWN"),
                "timestamp": str(record.get("ts", "")),
                "duration": str(record.get("duration", "")),
                "orig_bytes": str(record.get("orig_bytes", "")),
                "resp_bytes": str(record.get("resp_bytes", "")),
            }

            self.redis_client.xadd(
                self.stream_alerts,
                alert,
                maxlen=self.max_stream_length,
            )

        except redis.RedisError as e:
            logger.error(f"Failed to publish alert: {e}")
            self.stats["errors"] += 1

    def _clean_anomaly_tracker(self, source_ip: str):
        """
        Remove expired timestamps from the IP anomaly tracker.
        Keeps only entries within the sliding window.
        """
        now = time.time()
        cutoff = now - self._anomaly_window
        self._ip_anomaly_tracker[source_ip] = [
            ts for ts in self._ip_anomaly_tracker[source_ip] if ts > cutoff
        ]

    def _process_record(self, record: dict):
        """
        Process a single connection record through the ML pipeline.

        Uses IP-based rate tracking: individual anomalous connections
        are counted per source IP. Only when the count exceeds the
        threshold within the time window is an alert triggered.

        This filters sporadic false positives (normal browsing may
        produce 1-2 anomalous scores per minute) while catching real
        attacks (Nmap produces 500+ anomalous scores per minute).

        Args:
            record: Parsed Zeek connection record dictionary.
        """
        # Step 1: Extract features
        feature_vector = self.feature_extractor.extract(record)
        if feature_vector is None:
            logger.debug("Feature extraction returned None, skipping record")
            return

        # Step 2: Run ML inference
        if not self.anomaly_detector.is_trained:
            logger.warning("Model not yet trained — skipping inference")
            return

        prediction = self.anomaly_detector.predict_single(feature_vector)
        source_ip = record.get("id.orig_h", "unknown")

        # Step 3: Track per-IP anomaly rate
        self.stats["connections_processed"] += 1

        is_anomaly = prediction["label"] == -1
        anomaly_score = prediction["anomaly_score"]

        # Save every connection to database (with anomaly result)
        try:
            self.db.save_connection(record, anomaly_score, is_anomaly)
        except Exception as e:
            logger.debug(f"DB save failed: {e}")

        if is_anomaly:
            # Model flagged this connection — track it
            self.stats["anomalies_detected"] += 1
            self._ip_anomaly_tracker[source_ip].append(time.time())

            # Clean old entries and count recent anomalies
            self._clean_anomaly_tracker(source_ip)
            recent_count = len(self._ip_anomaly_tracker[source_ip])

            # Check if this IP exceeds the rate threshold
            now = time.time()
            last_alert = self._alerted_ips.get(source_ip, 0)

            if recent_count >= self._anomaly_rate_threshold and (now - last_alert) > self._alert_cooldown:
                # REAL THREAT — exceeds rate threshold!
                self._alerted_ips[source_ip] = now
                self._ip_anomaly_tracker[source_ip].clear()
                self.stats["alerts_triggered"] += 1

                logger.warning(
                    f"🚨 ATTACK DETECTED | IP: {source_ip} | "
                    f"Anomalies: {recent_count}/{self._anomaly_window}s | "
                    f"Score: {anomaly_score:.4f} | "
                    f"Proto: {record.get('proto', '?')} | "
                    f"Port: {record.get('id.resp_p', '?')}"
                )

                # Publish alert to Redis
                self._publish_alert(record, prediction)

                # Save alert to database
                try:
                    self.db.save_alert(
                        source_ip=source_ip,
                        dest_port=int(record.get('id.resp_p', 0)),
                        protocol=record.get('proto', '?'),
                        anomaly_score=anomaly_score,
                        anomaly_count=recent_count,
                    )
                except Exception as e:
                    logger.debug(f"DB alert save failed: {e}")

                # Trigger mitigation callback
                if self.on_anomaly:
                    try:
                        self.on_anomaly(record, prediction)
                    except Exception as e:
                        logger.error(f"Anomaly callback failed: {e}")

        else:
            self.stats["normals_detected"] += 1

        # Periodic status logging
        if self.stats["connections_processed"] % 100 == 0:
            logger.info(
                f"Processed {self.stats['connections_processed']} connections | "
                f"Anomalies: {self.stats['anomalies_detected']} | "
                f"Alerts: {self.stats['alerts_triggered']} | "
                f"Normal: {self.stats['normals_detected']}"
            )

    def _consume_loop(self):
        """
        Main consumer loop — reads from Redis Stream and processes records.
        Uses Redis consumer groups for reliable message delivery.
        """
        self._ensure_consumer_group()

        logger.info("Analysis worker consumer loop started")

        while self._running:
            try:
                # Read new messages from the stream
                messages = self.redis_client.xreadgroup(
                    groupname=self._consumer_group,
                    consumername=self._consumer_name,
                    streams={self.stream_connections: ">"},
                    count=100,         # Process up to 100 messages at a time
                    block=200,         # Block for 200ms if no messages
                )

                if not messages:
                    continue

                for stream_name, entries in messages:
                    for entry_id, fields in entries:
                        try:
                            # Convert Redis string fields back to proper types
                            record = {}
                            for k, v in fields.items():
                                if v == "" or v == "None":
                                    record[k] = None
                                else:
                                    # Try numeric conversion
                                    try:
                                        if "." in v:
                                            record[k] = float(v)
                                        else:
                                            record[k] = int(v)
                                    except (ValueError, TypeError):
                                        record[k] = v

                            self._process_record(record)

                            # Acknowledge the message
                            self.redis_client.xack(
                                self.stream_connections,
                                self._consumer_group,
                                entry_id,
                            )

                        except Exception as e:
                            logger.error(
                                f"Error processing message {entry_id}: {e}",
                                exc_info=True,
                            )
                            self.stats["errors"] += 1

            except redis.ResponseError as e:
                if "NOGROUP" in str(e):
                    logger.warning("Consumer group missing (stream deleted?). Recreating...")
                    self._ensure_consumer_group()
                else:
                    logger.error(f"Redis response error: {e}", exc_info=True)
                time.sleep(1)
            except redis.ConnectionError:
                logger.error("Lost Redis connection, retrying in 2s...")
                time.sleep(2)
            except Exception as e:
                logger.error(f"Consumer loop error: {e}", exc_info=True)
                time.sleep(1)

    def start(self, blocking: bool = True):
        """
        Start the analysis worker.

        Args:
            blocking: If True, blocks the current thread.
        """
        model_status = "READY" if self.anomaly_detector.is_trained else "NOT TRAINED"

        logger.info("=" * 60)
        logger.info("NetSentinel — Analysis Worker Starting")
        logger.info(f"  Input stream:  {self.stream_connections}")
        logger.info(f"  Alert stream:  {self.stream_alerts}")
        logger.info(f"  Model status:  {model_status}")
        logger.info(f"  Consumer:      {self._consumer_group}/{self._consumer_name}")
        logger.info("=" * 60)

        self._running = True

        if blocking:
            try:
                self._consume_loop()
            except KeyboardInterrupt:
                logger.info("Worker stopped by user (Ctrl+C)")
                self.stop()
        else:
            self._thread = threading.Thread(
                target=self._consume_loop,
                name="AnalysisWorker",
                daemon=True,
            )
            self._thread.start()
            logger.info("Worker started in background thread")

    def stop(self):
        """Stop the worker gracefully."""
        logger.info("Stopping Analysis Worker...")
        self._running = False

        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)

        logger.info(f"Worker stopped. Final stats: {self.stats}")

    def get_stats(self) -> dict:
        """Return current processing statistics."""
        return self.stats.copy()


# ─── CLI Entry Point ────────────────────────────────────────
if __name__ == "__main__":
    import sys

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)-8s | %(name)-20s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    config_path = sys.argv[1] if len(sys.argv) > 1 else "config.yaml"

    worker = AnalysisWorker(config_path=config_path)
    worker.start(blocking=True)

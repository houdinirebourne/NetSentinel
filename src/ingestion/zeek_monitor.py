"""
NetSentinel — Zeek Log Monitor
================================
Real-time monitor for Zeek conn.log files using the watchdog library.
Tails new entries and publishes them to a Redis Stream.

This module acts as the first stage of the N-IPS pipeline:
    Zeek (conn.log) → ZeekMonitor → Redis Stream (stream:connections)
"""

import json
import logging
import os
import time
import threading
from typing import Optional, Callable

import redis
import yaml

from src.ingestion.zeek_parser import ZeekParser

logger = logging.getLogger("netsentinel.ingestion.monitor")


class ZeekMonitor:
    """
    Monitors a Zeek conn.log file for new entries and publishes them
    to a Redis Stream in real-time.

    Uses file-tailing (similar to `tail -f`) to efficiently detect
    new log entries without re-reading the entire file.
    """

    def __init__(self, config_path: str = "config.yaml"):
        """
        Initialize the ZeekMonitor with configuration from YAML file.

        Args:
            config_path: Path to the config.yaml file.
        """
        # Load configuration
        with open(config_path, "r") as f:
            self.config = yaml.safe_load(f)

        # Zeek settings
        zeek_config = self.config.get("zeek", {})
        self.log_directory = zeek_config.get("log_directory", "/usr/local/zeek/logs/current")
        self.log_file = zeek_config.get("log_file", "conn.log")
        self.log_path = os.path.join(self.log_directory, self.log_file)
        self.watch_interval = zeek_config.get("watch_interval", 0.5)

        # Redis settings
        redis_config = self.config.get("redis", {})
        self.redis_client = redis.Redis(
            host=redis_config.get("host", "127.0.0.1"),
            port=redis_config.get("port", 6379),
            password=redis_config.get("password", "") or None,
            decode_responses=True,
        )
        self.stream_name = redis_config.get("stream_connections", "stream:connections")
        self.max_stream_length = redis_config.get("max_stream_length", 10000)

        # Parser
        self.parser = ZeekParser()

        # State tracking
        self._file_position: int = 0
        self._inode: Optional[int] = None
        self._running: bool = False
        self._thread: Optional[threading.Thread] = None

        # Statistics
        self.stats = {
            "lines_read": 0,
            "records_parsed": 0,
            "records_published": 0,
            "errors": 0,
        }

    def _check_redis_connection(self) -> bool:
        """Verify Redis is reachable."""
        try:
            self.redis_client.ping()
            logger.info("Redis connection established successfully")
            return True
        except redis.ConnectionError as e:
            logger.error(f"Cannot connect to Redis: {e}")
            return False

    def _publish_to_redis(self, record: dict) -> bool:
        """
        Publish a parsed connection record to the Redis Stream.

        Args:
            record: Parsed Zeek connection record.

        Returns:
            True if published successfully, False otherwise.
        """
        try:
            # Convert None values to empty strings for Redis compatibility
            redis_record = {
                k: json.dumps(v) if isinstance(v, (dict, list)) else str(v) if v is not None else ""
                for k, v in record.items()
            }

            # Add to Redis Stream with auto-generated ID
            self.redis_client.xadd(
                self.stream_name,
                redis_record,
                maxlen=self.max_stream_length,
            )
            self.stats["records_published"] += 1
            return True

        except redis.RedisError as e:
            logger.error(f"Failed to publish to Redis: {e}")
            self.stats["errors"] += 1
            return False

    def _detect_file_rotation(self) -> bool:
        """
        Detect if the log file has been rotated (new inode) or truncated.

        Returns:
            True if rotation was detected and position was reset.
        """
        try:
            stat = os.stat(self.log_path)
            current_inode = stat.st_ino
            current_size = stat.st_size

            # First time seeing the file
            if self._inode is None:
                self._inode = current_inode
                return False

            # File rotated (different inode) or truncated (smaller size)
            if current_inode != self._inode or current_size < self._file_position:
                logger.info(
                    f"Log file rotation detected "
                    f"(inode: {self._inode} → {current_inode}, "
                    f"size: {self._file_position} → {current_size})"
                )
                self._inode = current_inode
                self._file_position = 0
                self.parser = ZeekParser()  # Reset parser for new headers
                return True

            return False

        except FileNotFoundError:
            return False

    def _tail_log_file(self):
        """
        Tail the Zeek conn.log file, reading new lines as they appear.
        This is the main monitoring loop.

        On first start, skips to the END of the file so that only
        NEW connections (arriving after main.py starts) are processed.
        This prevents re-processing old training data which would
        inflate window-based features and cause false positives.
        """
        logger.info(f"Starting log tail on: {self.log_path}")

        # Skip to end of existing file on first start
        if self._file_position == 0 and os.path.exists(self.log_path):
            file_size = os.path.getsize(self.log_path)
            self._file_position = file_size
            logger.info(
                f"Skipping {file_size} bytes of existing data — "
                f"monitoring only NEW connections from now on"
            )

        while self._running:
            try:
                # Check if file exists
                if not os.path.exists(self.log_path):
                    logger.debug(f"Waiting for log file: {self.log_path}")
                    time.sleep(self.watch_interval * 2)
                    continue

                # Detect rotation
                self._detect_file_rotation()

                # Read new lines
                with open(self.log_path, "r") as f:
                    f.seek(self._file_position)
                    new_lines = f.readlines()
                    self._file_position = f.tell()

                if new_lines:
                    read_time = time.time()

                # Process each new line
                for line in new_lines:
                    self.stats["lines_read"] += 1
                    record = self.parser.parse_line(line)

                    if record is not None:
                        self.stats["records_parsed"] += 1
                        self._publish_to_redis(record)

                        if self.stats["records_parsed"] % 100 == 0:
                            logger.info(
                                f"Progress: {self.stats['records_parsed']} records parsed, "
                                f"{self.stats['records_published']} published"
                            )

            except FileNotFoundError:
                logger.debug(f"Log file not found, will retry: {self.log_path}")
            except PermissionError as e:
                logger.error(f"Permission denied reading log file: {e}")
            except Exception as e:
                logger.error(f"Unexpected error in tail loop: {e}", exc_info=True)
                self.stats["errors"] += 1

            time.sleep(self.watch_interval)

    def start(self, blocking: bool = True):
        """
        Start monitoring the Zeek log file.

        Args:
            blocking: If True, blocks the current thread. If False,
                     runs in a background thread.
        """
        # Verify Redis connection
        if not self._check_redis_connection():
            raise ConnectionError("Cannot start monitor: Redis is not available")

        logger.info("=" * 60)
        logger.info("NetSentinel — Zeek Log Monitor Starting")
        logger.info(f"  Log path:    {self.log_path}")
        logger.info(f"  Redis:       {self.config['redis']['host']}:{self.config['redis']['port']}")
        logger.info(f"  Stream:      {self.stream_name}")
        logger.info(f"  Interval:    {self.watch_interval}s")
        logger.info("=" * 60)

        self._running = True

        if blocking:
            try:
                self._tail_log_file()
            except KeyboardInterrupt:
                logger.info("Monitor stopped by user (Ctrl+C)")
                self.stop()
        else:
            self._thread = threading.Thread(
                target=self._tail_log_file,
                name="ZeekMonitor",
                daemon=True,
            )
            self._thread.start()
            logger.info("Monitor started in background thread")

    def stop(self):
        """Stop the monitoring loop gracefully."""
        logger.info("Stopping Zeek Log Monitor...")
        self._running = False

        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)

        logger.info(f"Monitor stopped. Final stats: {self.stats}")

    def get_stats(self) -> dict:
        """Return current monitoring statistics."""
        return self.stats.copy()


# ─── CLI Entry Point ────────────────────────────────────────
if __name__ == "__main__":
    import sys

    # Setup logging
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)-8s | %(name)-20s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    config_path = sys.argv[1] if len(sys.argv) > 1 else "config.yaml"

    monitor = ZeekMonitor(config_path=config_path)
    monitor.start(blocking=True)

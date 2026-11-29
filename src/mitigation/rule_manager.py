"""
NetSentinel — Firewall Rule Manager
======================================
Manages the lifecycle of dynamic firewall rules:
    - Tracks blocked IPs with timestamps
    - Automatically expires rules after TTL
    - Publishes mitigation events to Redis
    - Enforces maximum concurrent block limit
"""

import json
import logging
import threading
import time
from datetime import datetime
from typing import Optional

import redis
import yaml

from src.mitigation.firewall import Firewall, create_firewall

logger = logging.getLogger("netsentinel.mitigation.rule_manager")


class RuleManager:
    """
    Manages firewall rules with TTL-based auto-expiration.

    Each blocked IP is tracked with its block time and originating
    alert metadata. A background thread periodically checks for
    expired rules and removes them.
    """

    def __init__(self, config_path: str = "config.yaml"):
        """
        Initialize the Rule Manager.

        Args:
            config_path: Path to config.yaml.
        """
        with open(config_path, "r") as f:
            self.config = yaml.safe_load(f)

        # Mitigation settings
        mitigation_config = self.config.get("mitigation", {})
        self.enabled = mitigation_config.get("enabled", True)
        self.ttl_seconds = mitigation_config.get("ttl_seconds", 300)
        self.max_blocked_ips = mitigation_config.get("max_blocked_ips", 500)
        self.check_interval = mitigation_config.get("check_interval", 10)

        # Redis for publishing mitigation events
        redis_config = self.config.get("redis", {})
        self.redis_client = redis.Redis(
            host=redis_config.get("host", "127.0.0.1"),
            port=redis_config.get("port", 6379),
            password=redis_config.get("password", "") or None,
            decode_responses=True,
        )
        self.stream_mitigation = redis_config.get("stream_mitigation", "stream:mitigation")
        self.max_stream_length = redis_config.get("max_stream_length", 10000)

        # Firewall instance
        self.firewall: Firewall = create_firewall(config_path)

        # Blocked IP registry: {ip: {"blocked_at": timestamp, "alert": {...}}}
        self._blocked_registry: dict[str, dict] = {}
        self._lock = threading.RLock()

        # Background expiry thread
        self._running = False
        self._expiry_thread: Optional[threading.Thread] = None

        # Statistics
        self.stats = {
            "total_blocks": 0,
            "total_unblocks": 0,
            "ttl_expirations": 0,
            "active_blocks": 0,
        }

    def block_ip(self, ip: str, alert_data: Optional[dict] = None) -> bool:
        """
        Block an IP address and register it with TTL tracking.

        Args:
            ip: IP address to block.
            alert_data: Optional alert metadata from the anomaly detector.

        Returns:
            True if the IP was successfully blocked.
        """
        if not self.enabled:
            logger.debug("Mitigation is disabled in config")
            return False

        with self._lock:
            # Check if already blocked
            if ip in self._blocked_registry:
                logger.debug(f"IP {ip} is already blocked, refreshing TTL")
                self._blocked_registry[ip]["blocked_at"] = time.time()
                return True

            # Check max limit
            if len(self._blocked_registry) >= self.max_blocked_ips:
                logger.warning(
                    f"Maximum blocked IPs reached ({self.max_blocked_ips}). "
                    f"Evicting oldest entry."
                )
                self._evict_oldest()

            # Execute block
            success = self.firewall.block_ip(ip)

            if success:
                now = time.time()
                self._blocked_registry[ip] = {
                    "blocked_at": now,
                    "blocked_at_iso": datetime.fromtimestamp(now).isoformat(),
                    "ttl": self.ttl_seconds,
                    "alert": alert_data or {},
                }
                self.stats["total_blocks"] += 1
                self.stats["active_blocks"] = len(self._blocked_registry)

                # Publish mitigation event
                self._publish_event("BLOCK", ip, alert_data)

                logger.info(
                    f"🔒 Rule added: {ip} | TTL: {self.ttl_seconds}s | "
                    f"Active blocks: {self.stats['active_blocks']}"
                )

            return success

    def unblock_ip(self, ip: str, reason: str = "manual") -> bool:
        """
        Unblock an IP address and remove it from the registry.

        Args:
            ip: IP address to unblock.
            reason: Reason for unblocking (e.g., "ttl_expired", "manual").

        Returns:
            True if the IP was successfully unblocked.
        """
        with self._lock:
            success = self.firewall.unblock_ip(ip)

            if success:
                entry = self._blocked_registry.pop(ip, None)
                self.stats["total_unblocks"] += 1
                self.stats["active_blocks"] = len(self._blocked_registry)

                if reason == "ttl_expired":
                    self.stats["ttl_expirations"] += 1

                self._publish_event("UNBLOCK", ip, {"reason": reason})

                duration = ""
                if entry:
                    dur = time.time() - entry["blocked_at"]
                    duration = f" | Was blocked for: {dur:.1f}s"

                logger.info(
                    f"🔓 Rule removed: {ip} | Reason: {reason}{duration} | "
                    f"Active blocks: {self.stats['active_blocks']}"
                )

            return success

    def _evict_oldest(self):
        """Remove the oldest blocked IP to make room for a new one."""
        if not self._blocked_registry:
            return

        oldest_ip = min(
            self._blocked_registry,
            key=lambda ip: self._blocked_registry[ip]["blocked_at"],
        )
        self.unblock_ip(oldest_ip, reason="evicted")

    def _check_expirations(self):
        """Check for and remove expired firewall rules."""
        now = time.time()
        expired = []

        with self._lock:
            for ip, entry in self._blocked_registry.items():
                elapsed = now - entry["blocked_at"]
                if elapsed >= entry["ttl"]:
                    expired.append(ip)

        for ip in expired:
            logger.info(f"⏰ TTL expired for IP: {ip}")
            self.unblock_ip(ip, reason="ttl_expired")

    def _expiry_loop(self):
        """Background loop that periodically checks for expired rules."""
        logger.info(
            f"Rule expiry checker started (interval: {self.check_interval}s, "
            f"TTL: {self.ttl_seconds}s)"
        )

        while self._running:
            try:
                self._check_expirations()
            except Exception as e:
                logger.error(f"Expiry check error: {e}", exc_info=True)

            time.sleep(self.check_interval)

    def _publish_event(self, action: str, ip: str, data: Optional[dict] = None):
        """Publish a mitigation event to the Redis stream."""
        try:
            event = {
                "action": action,
                "ip": ip,
                "timestamp": datetime.now().isoformat(),
                "active_blocks": str(len(self._blocked_registry)),
            }
            if data:
                event["details"] = json.dumps(data, default=str)

            self.redis_client.xadd(
                self.stream_mitigation,
                event,
                maxlen=self.max_stream_length,
            )
        except redis.RedisError as e:
            logger.error(f"Failed to publish mitigation event: {e}")

    def start(self):
        """Start the background TTL expiry checker."""
        self._running = True
        self._expiry_thread = threading.Thread(
            target=self._expiry_loop,
            name="RuleExpiry",
            daemon=True,
        )
        self._expiry_thread.start()
        logger.info("Rule Manager started")

    def stop(self):
        """Stop the rule manager and clean up."""
        logger.info("Stopping Rule Manager...")
        self._running = False

        if self._expiry_thread and self._expiry_thread.is_alive():
            self._expiry_thread.join(timeout=5)

        logger.info(f"Rule Manager stopped. Final stats: {self.stats}")

    def get_blocked_ips(self) -> dict:
        """Return a copy of the blocked IP registry."""
        with self._lock:
            return self._blocked_registry.copy()

    def get_stats(self) -> dict:
        """Return current rule management statistics."""
        self.stats["active_blocks"] = len(self._blocked_registry)
        return self.stats.copy()

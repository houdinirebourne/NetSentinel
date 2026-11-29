"""
NetSentinel — Main Orchestrator
==================================
Master entry point that starts and coordinates all N-IPS components:

    1. Zeek Log Monitor   (Ingestion Layer)
    2. Analysis Worker     (ML Detection Layer)
    3. Rule Manager        (Mitigation Layer)

Usage:
    python main.py                    # Default config
    python main.py config.yaml        # Custom config path

All components run as background threads, with Ctrl+C for graceful shutdown.
"""

import logging
import signal
import sys
import time

import yaml

from src.ingestion.zeek_monitor import ZeekMonitor
from src.analysis.worker import AnalysisWorker
from src.mitigation.rule_manager import RuleManager
from src.utils.email_notifier import EmailNotifier


def setup_logging(config: dict):
    """Configure logging from the config file."""
    log_config = config.get("logging", {})

    logging.basicConfig(
        level=getattr(logging, log_config.get("level", "INFO")),
        format=log_config.get(
            "format",
            "%(asctime)s | %(levelname)-8s | %(name)-20s | %(message)s",
        ),
        datefmt=log_config.get("date_format", "%Y-%m-%dT%H:%M:%S"),
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler(
                log_config.get("log_file", "logs/netsentinel.log"),
                encoding="utf-8",
            ),
        ],
    )


def main():
    """Start the full N-IPS pipeline."""
    config_path = sys.argv[1] if len(sys.argv) > 1 else "config.yaml"

    # Load config for logging setup
    with open(config_path, "r") as f:
        config = yaml.safe_load(f)

    setup_logging(config)
    logger = logging.getLogger("netsentinel.main")

    logger.info("=" * 60)
    logger.info("  _   _      _   ____             _   _            _ ")
    logger.info(" | \\ | | ___| |_/ ___|  ___ _ __ | |_(_)_ __   ___| |")
    logger.info(" |  \\| |/ _ \\ __\\___ \\ / _ \\ '_ \\| __| | '_ \\ / _ \\ |")
    logger.info(" | |\\  |  __/ |_ ___) |  __/ | | | |_| | | | |  __/ |")
    logger.info(" |_| \\_|\\___|\\__|____/ \\___|_| |_|\\__|_|_| |_|\\___|_|")
    logger.info("")
    logger.info("  Unsupervised Network Anomaly Detection & Autonomous IPS")
    logger.info("=" * 60)

    # ── Initialize Components ─────────────────────────────────

    # 1. Rule Manager (must start first — worker needs its callback)
    logger.info("[1/3] Initializing Rule Manager...")
    rule_manager = RuleManager(config_path)
    rule_manager.start()

    email_notifier = EmailNotifier(config_path)

    # 2. Anomaly callback — bridges worker → rule manager
    def on_anomaly_detected(record: dict, prediction: dict):
        """Called by the Analysis Worker when an anomaly is detected."""
        source_ip = str(record.get("id.orig_h", "unknown"))

        alert_data = {
            "source_ip": source_ip,
            "dest_port": str(record.get("id.resp_p", "")),
            "proto": str(record.get("proto", "")),
            "anomaly_score": prediction.get("anomaly_score", 0),
            "confidence": prediction.get("confidence", 0),
            "classification": prediction.get("classification", "UNKNOWN"),
        }

        rule_manager.block_ip(source_ip, alert_data=alert_data)
        email_notifier.send_alert(source_ip, alert_data)

    # 3. Analysis Worker
    logger.info("[2/3] Initializing Analysis Worker...")
    worker = AnalysisWorker(config_path, on_anomaly=on_anomaly_detected)

    # 4. Zeek Monitor
    logger.info("[3/3] Initializing Zeek Monitor...")
    monitor = ZeekMonitor(config_path)

    # ── Start Pipeline ────────────────────────────────────────

    # Start worker in background thread
    worker.start(blocking=False)

    # Start monitor in background thread
    monitor.start(blocking=False)

    logger.info("")
    logger.info("🟢 NetSentinel is ACTIVE — All components running")
    logger.info("   Press Ctrl+C to stop")
    logger.info("")

    # ── Graceful Shutdown ─────────────────────────────────────

    shutdown_requested = False

    def signal_handler(sig, frame):
        nonlocal shutdown_requested
        if shutdown_requested:
            logger.warning("Force shutdown requested — exiting immediately")
            sys.exit(1)

        shutdown_requested = True
        logger.info("")
        logger.info("🔴 Shutdown signal received — stopping components...")

        monitor.stop()
        worker.stop()
        rule_manager.stop()

        logger.info("")
        logger.info("=" * 60)
        logger.info("  NetSentinel stopped gracefully")
        logger.info(f"  Monitor stats:  {monitor.get_stats()}")
        logger.info(f"  Worker stats:   {worker.get_stats()}")
        logger.info(f"  Rule stats:     {rule_manager.get_stats()}")
        logger.info("=" * 60)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    # Keep main thread alive
    try:
        while not shutdown_requested:
            time.sleep(1)
    except KeyboardInterrupt:
        signal_handler(signal.SIGINT, None)


if __name__ == "__main__":
    main()

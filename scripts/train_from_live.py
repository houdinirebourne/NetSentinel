"""
NetSentinel — Train Model from Live Zeek Logs
=============================================
Trains the Isolation Forest model using real network traffic collected
by Zeek (conn.log), instead of synthetic baseline data.
This ensures the model learns the actual "normal" profile of the network.

Usage:
    python scripts/train_from_live.py
    python scripts/train_from_live.py --log conn.log
"""

import argparse
import logging
import os
import sys
import time
import numpy as np

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.ingestion.zeek_parser import ZeekParser
from src.analysis.feature_extractor import FeatureExtractor
from src.analysis.anomaly_detector import AnomalyDetector

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)-20s | %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
logger = logging.getLogger("netsentinel.train_live")


def main():
    parser = argparse.ArgumentParser(description="Train model from real Zeek conn.log")
    parser.add_argument("--log", type=str, default="conn.log", help="Path to conn.log")
    parser.add_argument("--config", type=str, default="config.yaml", help="Path to config.yaml")
    args = parser.parse_args()

    print("=" * 60)
    print("  NetSentinel — Real Traffic Training Pipeline")
    print("=" * 60)
    print()

    if not os.path.exists(args.log):
        print(f"❌ ERROR: Log file '{args.log}' not found.")
        print("Make sure Zeek has generated traffic logs first.")
        sys.exit(1)

    # ── Step 1: Parse Zeek Logs & Extract Features ────────────
    print(f"📊 [1/2] Reading {args.log} and extracting features...")
    
    zeek_parser = ZeekParser()
    # Enable tracking to compute window features live
    extractor = FeatureExtractor(config_path=args.config, enable_tracking=True)
    
    vectors = []
    lines_read = 0
    records_parsed = 0

    with open(args.log, "r") as f:
        for line in f:
            lines_read += 1
            record = zeek_parser.parse_line(line)
            if record:
                records_parsed += 1
                # Extract features with live window tracking
                vec = extractor.extract(record)
                if vec is not None:
                    vectors.append(vec)

    if not vectors:
        print("❌ ERROR: No valid records found to build features.")
        sys.exit(1)

    X = np.vstack(vectors)
    print(f"  ✅ Parsed {records_parsed} connections from {lines_read} lines.")
    print(f"  ✅ Feature matrix shape: {X.shape} ({X.shape[0]} samples × {X.shape[1]} features)")
    print()

    # ── Step 2: Train Isolation Forest ────────────────────────
    print("🧠 [2/2] Training Isolation Forest on YOUR network profile...")
    start_time = time.time()

    detector = AnomalyDetector(config_path=args.config)
    metadata = detector.train(X)

    elapsed = time.time() - start_time

    print(f"  ✅ Model trained successfully in {elapsed:.2f}s!")
    print(f"  📁 Saved to: {metadata['model_path']}")
    print(f"  🔢 Parameters: n_estimators={metadata['n_estimators']}, "
          f"contamination={metadata['contamination']}")
    print()

    print("=" * 60)
    print("  🎉 Setup Complete! NetSentinel now knows your network.")
    print("  Next steps:")
    print("    1. Restart 'python main.py' to load the new model")
    print("    2. Clear dashboard data")
    print("    3. Start attacks to see true anomaly detection")
    print("=" * 60)


if __name__ == "__main__":
    main()

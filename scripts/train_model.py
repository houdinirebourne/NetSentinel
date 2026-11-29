"""
NetSentinel — Model Training Script
=======================================
Generates baseline normal traffic data and trains the Isolation Forest model.

Usage:
    python scripts/train_model.py                    # Default: 2000 samples
    python scripts/train_model.py --samples 5000     # Custom sample count
    python scripts/train_model.py --config my.yaml   # Custom config
"""

import argparse
import csv
import logging
import os
import sys
import time

import numpy as np

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.analysis.feature_extractor import FeatureExtractor
from src.analysis.anomaly_detector import AnomalyDetector
from src.utils.generate_baseline import generate_baseline_csv
from src.storage.database import DatabaseManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)-20s | %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
logger = logging.getLogger("netsentinel.train")

# Window feature names — must match FeatureExtractor
WINDOW_FEATURE_NAMES = [
    "unique_dst_ports_60s",
    "conn_count_60s",
    "conn_rate_10s",
    "avg_duration_60s",
    "failed_conn_ratio_60s",
]


def load_baseline_csv(csv_path: str) -> list[dict]:
    """Load baseline CSV as a list of record dictionaries."""
    records = []
    with open(csv_path, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            # Convert numeric fields
            for key in row:
                try:
                    if "." in row[key]:
                        row[key] = float(row[key])
                    else:
                        row[key] = int(row[key])
                except (ValueError, TypeError):
                    pass
            records.append(row)
    return records


def main():
    parser = argparse.ArgumentParser(description="Train the N-IPS Isolation Forest model")
    parser.add_argument("--samples", type=int, default=2000, help="Number of baseline samples to generate")
    parser.add_argument("--config", type=str, default="config.yaml", help="Path to config.yaml")
    parser.add_argument("--data", type=str, default="data/baseline_normal.csv", help="Path to  baseline CSV")
    args = parser.parse_args()

    print("=" * 60)
    print("  NetSentinel — Model Training Pipeline")
    print("=" * 60)
    print()

    # ── Step 1: Generate baseline data ────────────────────────
    print("📊 [1/3] Generating baseline normal traffic data...")
    csv_path = generate_baseline_csv(
        output_path=args.data,
        num_records=args.samples,
    )
    print()

    # ── Step 2: Extract features ──────────────────────────────
    print("🔧 [2/3] Extracting feature vectors...")

    records = load_baseline_csv(csv_path)
    logger.info(f"Loaded {len(records)} records from {csv_path}")

    # Use FeatureExtractor WITHOUT live tracking (training mode)
    extractor = FeatureExtractor(config_path=args.config, enable_tracking=False)

    vectors = []
    for record in records:
        # Build window features from the CSV columns
        window_features = {}
        for wf_name in WINDOW_FEATURE_NAMES:
            if wf_name in record:
                window_features[wf_name] = float(record[wf_name])

        vec = extractor.extract(record, window_features=window_features)
        if vec is not None:
            vectors.append(vec)

    X = np.vstack(vectors)
    print(f"  ✅ Feature matrix shape: {X.shape} ({X.shape[0]} samples × {X.shape[1]} features)")
    print(f"  📋 Features: {extractor.get_feature_names()}")
    print()

    # ── Step 3: Train Isolation Forest ────────────────────────
    print("🧠 [3/3] Training Isolation Forest...")
    start_time = time.time()

    detector = AnomalyDetector(config_path=args.config)
    metadata = detector.train(X)

    elapsed = time.time() - start_time

    print(f"  ✅ Model trained in {elapsed:.2f}s")
    print(f"  📁 Saved to: {metadata['model_path']}")
    print(f"  🔢 Parameters: n_estimators={metadata['n_estimators']}, "
          f"contamination={metadata['contamination']}")
    print()

    # ── Quick sanity check ────────────────────────────────────
    print("🧪 Running sanity check...")

    # Test with a normal sample (should be classified as normal)
    labels, scores = detector.predict(X[:5])
    normal_count = sum(1 for l in labels if l == 1)
    print(f"  First 5 baseline samples: {normal_count}/5 classified as NORMAL")

    # Test with an obviously anomalous sample
    anomalous_vector = np.zeros((1, X.shape[1]))
    anomalous_vector[0, 0] = 99999     # extreme duration
    anomalous_vector[0, 1] = 0         # zero orig_bytes
    anomalous_vector[0, 10] = 999      # extreme bytes_ratio
    anomalous_vector[0, 11] = 100      # extreme unique_dst_ports
    anomalous_vector[0, 12] = 500      # extreme conn_count

    anom_labels, anom_scores = detector.predict(anomalous_vector)
    print(f"  Synthetic anomaly sample: {'ANOMALY ✅' if anom_labels[0] == -1 else 'NORMAL ❌'} "
          f"(score: {anom_scores[0]:.4f})")

    print()
    print("=" * 60)
    print("  ✅ Training complete! Model is ready for inference.")
    print("=" * 60)

    # ── Step 4: Save training data to database ────────────────
    print()
    print("💾 Saving training data to database...")
    db = DatabaseManager()
    db.save_training_batch(records)
    summary = db.get_summary()
    print(f"  ✅ {summary['training_records']} records saved to {summary['db_path']}")
    print(f"  📦 Database size: {summary['db_size_mb']} MB")
    db.close()


if __name__ == "__main__":
    main()

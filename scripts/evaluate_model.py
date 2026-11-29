#!/usr/bin/env python3
"""
NetSentinel — Model Evaluation with CIC-IDS2017
==================================================
Evaluates the trained Isolation Forest model against the labeled
CIC-IDS2017 dataset to compute Precision, Recall, F1 Score,
and per-attack-type detection rates.

The CIC-IDS2017 dataset provides labeled network flows (BENIGN vs attack types).
We map CIC features to our Zeek-based feature format and run our model.

Usage:
    python scripts/evaluate_model.py --data-dir data/cicids2017/

Output:
    - Classification Report (Precision, Recall, F1)
    - Confusion Matrix
    - Per-Attack Detection Rate
    - Results saved to evaluation/results.txt
"""

import argparse
import glob
import logging
import os
import sys
import time

import numpy as np
import pandas as pd
import yaml
import joblib
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    accuracy_score,
)

# Add project root to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.analysis.feature_extractor import FeatureExtractor

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("evaluate")


# ─── CIC-IDS2017 Feature Mapping ────────────────────────────────
# Maps CIC-IDS2017 CSV columns to our Zeek-based feature names

CIC_TO_ZEEK_MAP = {
    "Flow Duration": "duration",          # CIC: microseconds → convert to seconds
    "Total Fwd Packets": "orig_pkts",
    "Total Backward Packets": "resp_pkts",
    "Total Length of Fwd Packets": "orig_bytes",
    "Total Length of Bwd Packets": "resp_bytes",
    "Protocol": "proto",                  # CIC: 6=TCP, 17=UDP
}

# CIC protocol numbers to names
PROTO_NUM_MAP = {6: "tcp", 17: "udp", 1: "icmp"}

# Attack label grouping
ATTACK_GROUPS = {
    "BENIGN": "Normal",
    "Bot": "Bot",
    "DDoS": "DDoS",
    "DoS GoldenEye": "DoS",
    "DoS Hulk": "DoS",
    "DoS Slowhttptest": "DoS",
    "DoS slowloris": "DoS",
    "FTP-Patator": "Brute Force",
    "SSH-Patator": "Brute Force",
    "Heartbleed": "Exploit",
    "Infiltration": "Infiltration",
    "PortScan": "Port Scan",
    "Web Attack – Brute Force": "Web Attack",
    "Web Attack – Sql Injection": "Web Attack",
    "Web Attack – XSS": "Web Attack",
    "Web Attack \\x96 Brute Force": "Web Attack",
    "Web Attack \\x96 Sql Injection": "Web Attack",
    "Web Attack \\x96 XSS": "Web Attack",
}


def load_cic_data(data_dir: str, sample_size: int = 50000) -> pd.DataFrame:
    """
    Load CIC-IDS2017 CSV files and return a balanced sample.

    Args:
        data_dir: Directory containing CIC CSV files.
        sample_size: Total number of samples to use.

    Returns:
        DataFrame with mapped features and labels.
    """
    csv_files = glob.glob(os.path.join(data_dir, "*.csv"))
    parquet_files = glob.glob(os.path.join(data_dir, "*.parquet"))
    all_files = csv_files + parquet_files

    if not all_files:
        # Check subdirectories too
        csv_files = glob.glob(os.path.join(data_dir, "**", "*.csv"), recursive=True)
        parquet_files = glob.glob(os.path.join(data_dir, "**", "*.parquet"), recursive=True)
        all_files = csv_files + parquet_files

    if not all_files:
        logger.error(f"No CSV or Parquet files found in {data_dir}")
        sys.exit(1)

    logger.info(f"Found {len(all_files)} data files in {data_dir}")

    frames = []
    for f in all_files:
        logger.info(f"  Loading: {os.path.basename(f)}")
        try:
            if f.endswith(".parquet"):
                df = pd.read_parquet(f)
            else:
                df = pd.read_csv(f, encoding="utf-8", low_memory=False)
            # Strip whitespace from column names
            df.columns = df.columns.str.strip()
            frames.append(df)
        except Exception as e:
            logger.warning(f"  Failed to load {f}: {e}")

    if not frames:
        logger.error("No CSV files could be loaded")
        sys.exit(1)

    data = pd.concat(frames, ignore_index=True)
    logger.info(f"Total records loaded: {len(data):,}")

    # Check for label column (different versions use different names)
    label_col = None
    for col_name in ["Label", "label", " Label"]:
        if col_name in data.columns:
            label_col = col_name
            break

    if label_col is None:
        logger.error(f"Label column not found. Columns: {list(data.columns)[:10]}")
        sys.exit(1)

    data["label"] = data[label_col].str.strip()

    # Show label distribution
    logger.info("Label distribution:")
    for label, count in data["label"].value_counts().head(15).items():
        logger.info(f"  {label}: {count:,}")

    # Replace inf/nan with 0
    data = data.replace([np.inf, -np.inf], np.nan).fillna(0)

    # Normalize label — case-insensitive check for benign
    data["is_benign"] = data["label"].str.lower().str.strip() == "benign"

    # Sample (balanced: 50% normal, 50% attack)
    normal = data[data["is_benign"]]
    attack = data[~data["is_benign"]]

    half = sample_size // 2
    normal_sample = normal.sample(n=min(half, len(normal)), random_state=42)
    attack_sample = attack.sample(n=min(half, len(attack)), random_state=42)

    result = pd.concat([normal_sample, attack_sample], ignore_index=True)
    result = result.sample(frac=1, random_state=42).reset_index(drop=True)  # Shuffle

    logger.info(f"Evaluation sample: {len(result):,} records "
                f"({len(normal_sample):,} normal + {len(attack_sample):,} attack)")

    return result


def map_cic_to_zeek(df: pd.DataFrame) -> list[dict]:
    """
    Convert CIC-IDS2017 rows to Zeek-like record dictionaries.

    Args:
        df: CIC DataFrame.

    Returns:
        List of dicts compatible with FeatureExtractor.extract().
    """
    records = []
    for _, row in df.iterrows():
        # Duration: CIC uses microseconds → seconds
        duration_col = None
        for col in ["Flow Duration", " Flow Duration"]:
            if col in df.columns:
                duration_col = col
                break
        duration_us = float(row.get(duration_col or "Flow Duration", 0))
        duration = max(duration_us / 1_000_000.0, 0)

        # Packets
        orig_pkts_col = next((c for c in df.columns if "Total Fwd Packets" in c), None)
        resp_pkts_col = next((c for c in df.columns if "Total Backward Packets" in c or "Total Bwd packets" in c), None)
        orig_bytes_col = next((c for c in df.columns if "Total Length of Fwd Packet" in c), None)
        resp_bytes_col = next((c for c in df.columns if "Total Length of Bwd Packet" in c), None)
        proto_col = next((c for c in df.columns if c.strip() == "Protocol"), None)

        orig_pkts = float(row.get(orig_pkts_col, 0)) if orig_pkts_col else 0
        resp_pkts = float(row.get(resp_pkts_col, 0)) if resp_pkts_col else 0
        orig_bytes = float(row.get(orig_bytes_col, 0)) if orig_bytes_col else 0
        resp_bytes = float(row.get(resp_bytes_col, 0)) if resp_bytes_col else 0

        # Protocol
        proto_num = int(float(row.get(proto_col, 6))) if proto_col else 6
        proto = PROTO_NUM_MAP.get(proto_num, "tcp")

        record = {
            "duration": duration,
            "orig_bytes": orig_bytes,
            "resp_bytes": resp_bytes,
            "orig_pkts": orig_pkts,
            "resp_pkts": resp_pkts,
            "missed_bytes": 0,
            "proto": proto,
            "id.orig_h": "eval",  # Dummy — window features disabled
            "id.resp_p": 0,
        }
        records.append(record)

    return records


def evaluate(data_dir: str, model_path: str, sample_size: int, contamination_override=None):
    """
    Run full evaluation pipeline.

    Strategy: Train Isolation Forest on CIC benign data, then test on
    mixed benign+attack data. This validates our ALGORITHM on the
    benchmark dataset. The production model (trained on our network)
    remains unchanged.
    """

    # ── Step 1: Load data ───────────────────────────────────
    logger.info("=" * 60)
    logger.info("  NetSentinel — Model Evaluation (CIC-IDS2017)")
    logger.info("=" * 60)

    df = load_cic_data(data_dir, sample_size)

    # ── Step 2: Map to Zeek format ──────────────────────────
    logger.info("Mapping CIC features to Zeek format...")
    records = map_cic_to_zeek(df)

    # ── Step 3: Extract features ────────────────────────────
    logger.info("Extracting feature vectors...")
    extractor = FeatureExtractor(enable_tracking=False)

    feature_vectors = []
    skipped = 0
    for record in records:
        vec = extractor.extract(record)
        if vec is not None:
            feature_vectors.append(vec)
        else:
            skipped += 1

    X = np.vstack(feature_vectors)
    logger.info(f"Feature vectors: {X.shape[0]:,} × {X.shape[1]} dimensions")
    if skipped > 0:
        logger.warning(f"Skipped {skipped} records during feature extraction")

    # Align labels with successfully extracted features
    labels = df["label"].values[:len(feature_vectors)]
    labels_lower = np.array([l.lower().strip() for l in labels])

    # ── Step 4: Split — train on benign, test on mixed ──────
    benign_mask = labels_lower == "benign"
    attack_mask = ~benign_mask

    X_benign = X[benign_mask]
    X_attack = X[attack_mask]

    # Use 70% of benign for training, 30% for testing
    from sklearn.model_selection import train_test_split
    X_benign_train, X_benign_test = train_test_split(
        X_benign, test_size=0.3, random_state=42
    )

    logger.info(f"Training set: {len(X_benign_train):,} benign records")
    logger.info(f"Test set: {len(X_benign_test):,} benign + {len(X_attack):,} attack = {len(X_benign_test) + len(X_attack):,}")

    # ── Step 5: Train Isolation Forest on CIC benign ────────
    logger.info("Training Isolation Forest on CIC benign data...")
    from sklearn.ensemble import IsolationForest

    # Load production model config
    with open("config.yaml", "r") as f:
        config = yaml.safe_load(f)

    ml_config = config.get("model", {})
    contamination = contamination_override or ml_config.get("contamination", "auto")
    logger.info(f"Contamination: {contamination}")

    eval_model = IsolationForest(
        n_estimators=ml_config.get("n_estimators", 100),
        contamination=contamination,
        max_samples=ml_config.get("max_samples", "auto"),
        random_state=ml_config.get("random_state", 42),
    )
    eval_model.fit(X_benign_train)
    logger.info("Training complete!")

    # ── Step 6: Predict on test set ─────────────────────────
    X_test = np.vstack([X_benign_test, X_attack])
    y_true_labels = np.concatenate([
        np.full(len(X_benign_test), "benign"),
        labels[attack_mask]
    ])

    logger.info("Running inference on test set...")
    start = time.time()
    predictions = eval_model.predict(X_test)
    elapsed = time.time() - start
    logger.info(f"Inference complete: {elapsed:.2f}s ({len(predictions)/elapsed:.0f} records/sec)")

    # Ground truth: benign = 1 (normal), attack = -1 (anomaly)
    y_true = np.where(
        np.array([l.lower().strip() for l in y_true_labels]) == "benign", 1, -1
    )
    y_pred = predictions

    # Binary labels for sklearn
    y_true_binary = np.where(y_true == -1, 1, 0)   # 1 = attack
    y_pred_binary = np.where(y_pred == -1, 1, 0)    # 1 = predicted attack

    # Metrics
    precision = precision_score(y_true_binary, y_pred_binary, zero_division=0)
    recall = recall_score(y_true_binary, y_pred_binary, zero_division=0)
    f1 = f1_score(y_true_binary, y_pred_binary, zero_division=0)
    accuracy = accuracy_score(y_true_binary, y_pred_binary)
    cm = confusion_matrix(y_true_binary, y_pred_binary, labels=[0, 1])

    # ── Step 6: Per-attack-type detection ───────────────────
    attack_results = {}
    for label in df["label"].unique():
        if label.lower().strip() == "benign":
            continue
        mask = labels == label
        if mask.sum() == 0:
            continue
        attack_preds = predictions[mask[:len(predictions)]]
        detected = (attack_preds == -1).sum()
        total = len(attack_preds)
        rate = detected / total if total > 0 else 0
        group = ATTACK_GROUPS.get(label, label)
        attack_results[label] = {
            "group": group,
            "total": total,
            "detected": detected,
            "rate": rate,
        }

    # ── Step 7: Print results ───────────────────────────────
    print()
    print("=" * 60)
    print("  📊 EVALUATION RESULTS")
    print("=" * 60)
    print()

    print(f"  Dataset:     CIC-IDS2017")
    print(f"  Samples:     {len(predictions):,}")
    print(f"  Normal:      {(y_true == 1).sum():,}")
    print(f"  Attack:      {(y_true == -1).sum():,}")
    print()

    print("─── Overall Metrics ───")
    print(f"  Accuracy:    {accuracy:.4f} ({accuracy*100:.1f}%)")
    print(f"  Precision:   {precision:.4f} ({precision*100:.1f}%)")
    print(f"  Recall:      {recall:.4f} ({recall*100:.1f}%)")
    print(f"  F1 Score:    {f1:.4f} ({f1*100:.1f}%)")
    print()

    print("─── Confusion Matrix ───")
    print(f"                  Predicted Normal  Predicted Attack")
    print(f"  Actual Normal:  {cm[0][0]:>10,}       {cm[0][1]:>10,}")
    print(f"  Actual Attack:  {cm[1][0]:>10,}       {cm[1][1]:>10,}")
    print()

    tp = cm[1][1]
    fp = cm[0][1]
    fn = cm[1][0]
    tn = cm[0][0]
    print(f"  True Positives (Doğru Alarm):  {tp:,}")
    print(f"  False Positives (Yanlış Alarm): {fp:,}")
    print(f"  True Negatives (Doğru Sessiz):  {tn:,}")
    print(f"  False Negatives (Kaçırılan):    {fn:,}")
    print()

    print("─── Per-Attack Detection Rate ───")
    for label, info in sorted(attack_results.items(), key=lambda x: x[1]["rate"], reverse=True):
        bar = "█" * int(info["rate"] * 20)
        print(f"  {label:30s}  {info['detected']:>4}/{info['total']:<4}  "
              f"{info['rate']*100:5.1f}%  {bar}")
    print()

    # ── Step 8: Save results ────────────────────────────────
    os.makedirs("evaluation", exist_ok=True)
    results_file = "evaluation/results.txt"

    with open(results_file, "w") as f:
        f.write("NetSentinel — Model Evaluation Results\n")
        f.write(f"Dataset: CIC-IDS2017\n")
        f.write(f"Date: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Samples: {len(predictions)}\n\n")
        f.write(f"Accuracy:  {accuracy:.4f}\n")
        f.write(f"Precision: {precision:.4f}\n")
        f.write(f"Recall:    {recall:.4f}\n")
        f.write(f"F1 Score:  {f1:.4f}\n\n")
        f.write(f"Confusion Matrix:\n")
        f.write(f"  TN={tn}  FP={fp}\n")
        f.write(f"  FN={fn}  TP={tp}\n\n")
        f.write("Per-Attack Detection:\n")
        for label, info in sorted(attack_results.items(), key=lambda x: x[1]["rate"], reverse=True):
            f.write(f"  {label}: {info['detected']}/{info['total']} ({info['rate']*100:.1f}%)\n")

    logger.info(f"Results saved to: {results_file}")

    # ── Step 9: Generate visualizations ──────────────────────
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        fig, axes = plt.subplots(1, 2, figsize=(14, 5))

        # Confusion Matrix heatmap
        ax1 = axes[0]
        im = ax1.imshow(cm, cmap="Blues", interpolation="nearest")
        ax1.set_title("Confusion Matrix", fontsize=14, fontweight="bold")
        ax1.set_xlabel("Predicted")
        ax1.set_ylabel("Actual")
        ax1.set_xticks([0, 1])
        ax1.set_yticks([0, 1])
        ax1.set_xticklabels(["Normal", "Attack"])
        ax1.set_yticklabels(["Normal", "Attack"])
        for i in range(2):
            for j in range(2):
                ax1.text(j, i, f"{cm[i][j]:,}", ha="center", va="center",
                         fontsize=14, color="white" if cm[i][j] > cm.max()/2 else "black")
        fig.colorbar(im, ax=ax1, fraction=0.046)

        # Per-attack detection rate bar chart
        ax2 = axes[1]
        if attack_results:
            sorted_attacks = sorted(attack_results.items(), key=lambda x: x[1]["rate"], reverse=True)
            names = [k[:20] for k, _ in sorted_attacks]
            rates = [v["rate"] * 100 for _, v in sorted_attacks]
            colors = ["#e74c3c" if r >= 60 else "#f39c12" if r >= 40 else "#95a5a6" for r in rates]
            bars = ax2.barh(names, rates, color=colors)
            ax2.set_xlabel("Detection Rate (%)")
            ax2.set_title("Per-Attack Detection", fontsize=14, fontweight="bold")
            ax2.set_xlim(0, 105)
            for bar, rate in zip(bars, rates):
                ax2.text(bar.get_width() + 1, bar.get_y() + bar.get_height()/2,
                         f"{rate:.1f}%", va="center", fontsize=9)
            ax2.invert_yaxis()

        plt.tight_layout()
        plot_path = "evaluation/results_plot.png"
        plt.savefig(plot_path, dpi=150, bbox_inches="tight")
        plt.close()
        logger.info(f"Plots saved to: {plot_path}")
    except ImportError:
        logger.warning("matplotlib not installed — skipping plots")

    print("=" * 60)
    print(f"  ✅ Evaluation complete! Results saved to {results_file}")
    print("=" * 60)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluate model with CIC-IDS2017")
    parser.add_argument(
        "--data-dir",
        default="data/cicids2017",
        help="Directory containing CIC-IDS2017 CSV files (default: data/cicids2017/)",
    )
    parser.add_argument(
        "--model",
        default="models/isolation_forest.pkl",
        help="Path to trained model (default: models/isolation_forest.pkl)",
    )
    parser.add_argument(
        "--sample-size",
        type=int,
        default=50000,
        help="Number of samples to evaluate (default: 50000)",
    )
    parser.add_argument(
        "--contamination",
        type=float,
        default=None,
        help="Override contamination parameter (e.g., 0.1, 0.15). Default: use config.yaml",
    )
    args = parser.parse_args()

    evaluate(args.data_dir, args.model, args.sample_size, args.contamination)

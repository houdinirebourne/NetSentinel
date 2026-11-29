#!/usr/bin/env python3
"""
NetSentinel — Multi-Model Comparison
========================================
Compares 4 unsupervised anomaly detection models on CIC-IDS2017:
    1. Isolation Forest
    2. One-Class SVM
    3. Local Outlier Factor (LOF)
    4. Autoencoder (MLP-based)

Usage:
    python scripts/compare_models.py --data-dir data/cicids2017/
"""

import os
import sys
import time

import numpy as np
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.neighbors import LocalOutlierFactor
from sklearn.cluster import DBSCAN
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import f1_score, precision_score, recall_score, accuracy_score

# Reuse data loading from evaluate_model
from scripts.evaluate_model import load_cic_data, map_cic_to_zeek
from src.analysis.feature_extractor import FeatureExtractor


def train_and_evaluate(model_name, model, X_train, X_test, y_true, is_autoencoder=False):
    """Train a model on benign data and evaluate on mixed test set."""
    print(f"\n{'─'*50}")
    print(f"  🔬 {model_name}")
    print(f"{'─'*50}")

    start = time.time()

    if is_autoencoder:
        # Autoencoder: train to reconstruct normal data
        scaler = StandardScaler()
        X_train_s = scaler.fit_transform(X_train)
        X_test_s = scaler.transform(X_test)

        model.fit(X_train_s, X_train_s)  # input = output (reconstruction)

        # Predict: high reconstruction error = anomaly
        X_reconstructed = model.predict(X_test_s)
        mse = np.mean((X_test_s - X_reconstructed) ** 2, axis=1)

        # Threshold: mean + 2*std of training reconstruction error
        X_train_recon = model.predict(X_train_s)
        train_mse = np.mean((X_train_s - X_train_recon) ** 2, axis=1)
        threshold = np.mean(train_mse) + 2 * np.std(train_mse)

        predictions = np.where(mse > threshold, -1, 1)
        train_time = time.time() - start
    else:
        model.fit(X_train)
        train_time = time.time() - start

        start = time.time()
        if isinstance(model, LocalOutlierFactor):
            # LOF requires fit_predict for novelty detection
            model_novelty = LocalOutlierFactor(
                n_neighbors=model.n_neighbors,
                contamination=model.contamination,
                novelty=True,
            )
            model_novelty.fit(X_train)
            predictions = model_novelty.predict(X_test)
        elif isinstance(model, DBSCAN):
            # DBSCAN: cluster test data — noise points (-1) are anomalies
            scaler = StandardScaler()
            X_test_s = scaler.fit_transform(X_test)
            db_labels = model.fit_predict(X_test_s)
            # DBSCAN labels: -1 = noise (anomaly), 0+ = cluster (normal)
            predictions = np.where(db_labels == -1, -1, 1)
        else:
            predictions = model.predict(X_test)

    # Calculate metrics
    f1 = f1_score(y_true, predictions, pos_label=-1)
    precision = precision_score(y_true, predictions, pos_label=-1)
    recall = recall_score(y_true, predictions, pos_label=-1)
    accuracy = accuracy_score(y_true, predictions)

    print(f"  ⏱️  Training time: {train_time:.2f}s")
    print(f"  📊 F1 Score:  {f1:.4f}")
    print(f"     Precision: {precision:.4f}")
    print(f"     Recall:    {recall:.4f}")
    print(f"     Accuracy:  {accuracy:.4f}")

    return {
        "model": model_name,
        "f1": f1,
        "precision": precision,
        "recall": recall,
        "accuracy": accuracy,
        "train_time": train_time,
    }


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Compare anomaly detection models")
    parser.add_argument("--data-dir", default="data/cicids2017/", help="CIC-IDS2017 data directory")
    parser.add_argument("--samples", type=int, default=50000, help="Total samples to use")
    args = parser.parse_args()

    print("=" * 60)
    print("  NetSentinel — Multi-Model Comparison")
    print("  Dataset: CIC-IDS2017")
    print("=" * 60)

    # Load config
    with open("config.yaml", "r") as f:
        config = yaml.safe_load(f)
    ml = config.get("model", {})

    # Step 1: Load and prepare data
    print("\n📂 Loading CIC-IDS2017 data...")
    df = load_cic_data(args.data_dir, args.samples)
    records = map_cic_to_zeek(df)

    # Step 2: Extract features
    print("\n🔧 Extracting features...")
    extractor = FeatureExtractor(enable_tracking=False)
    vectors = [extractor.extract(r) for r in records]
    valid = [(v, i) for i, v in enumerate(vectors) if v is not None]
    X = np.vstack([v for v, _ in valid])
    valid_indices = [i for _, i in valid]
    labels = df["label"].values[valid_indices]

    print(f"  Feature matrix: {X.shape[0]} × {X.shape[1]}")

    # Step 3: Split — train on benign, test on mixed
    labels_lower = np.array([l.lower().strip() for l in labels])
    benign_mask = labels_lower == "benign"

    X_benign = X[benign_mask]
    X_attack = X[~benign_mask]

    X_train, X_benign_test = train_test_split(X_benign, test_size=0.3, random_state=42)
    X_test = np.vstack([X_benign_test, X_attack])
    y_true = np.concatenate([np.ones(len(X_benign_test)), -np.ones(len(X_attack))])

    print(f"  Train: {len(X_train)} benign")
    print(f"  Test:  {len(X_benign_test)} benign + {len(X_attack)} attack = {len(X_test)}")

    # Step 4: Define models
    # Use 'auto' contamination for benchmark evaluation
    # (production uses config.yaml value for real-time detection)
    models = [
        ("Isolation Forest", IsolationForest(
            n_estimators=ml.get("n_estimators", 100),
            contamination="auto",
            random_state=42, n_jobs=-1,
        ), False),
        ("One-Class SVM", OneClassSVM(
            kernel="rbf", gamma="scale", nu=0.1,
        ), False),
        ("Local Outlier Factor", LocalOutlierFactor(
            n_neighbors=20, contamination="auto",
            novelty=False,
        ), False),
        ("Autoencoder (MLP)", MLPRegressor(
            hidden_layer_sizes=(X.shape[1], 8, X.shape[1]),
            activation="relu", max_iter=200, random_state=42,
            early_stopping=True, validation_fraction=0.1,
        ), True),
        ("DBSCAN", DBSCAN(
            eps=1.5, min_samples=10,
        ), False),
    ]

    # Step 5: Train and evaluate each model
    results = []
    for name, model, is_ae in models:
        result = train_and_evaluate(name, model, X_train, X_test, y_true, is_ae)
        results.append(result)

    # Step 6: Print comparison table
    print("\n" + "=" * 70)
    print("  📊 MODEL COMPARISON RESULTS")
    print("=" * 70)
    print(f"  {'Model':<25} {'F1':>8} {'Precision':>10} {'Recall':>8} {'Time':>8}")
    print(f"  {'-'*25} {'-'*8} {'-'*10} {'-'*8} {'-'*8}")

    best = max(results, key=lambda r: r["f1"])
    for r in sorted(results, key=lambda r: r["f1"], reverse=True):
        marker = " ⭐" if r["model"] == best["model"] else ""
        print(f"  {r['model']:<25} {r['f1']:>8.4f} {r['precision']:>10.4f} "
              f"{r['recall']:>8.4f} {r['train_time']:>7.2f}s{marker}")

    print(f"\n  🏆 Best model: {best['model']} (F1: {best['f1']:.4f})")
    print("=" * 70)

    # Step 7: Save results
    os.makedirs("evaluation", exist_ok=True)
    with open("evaluation/model_comparison.txt", "w") as f:
        f.write("NetSentinel — Multi-Model Comparison Results\n")
        f.write(f"Dataset: CIC-IDS2017\n")
        f.write(f"Date: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Samples: {len(X_test)}\n\n")
        for r in sorted(results, key=lambda r: r["f1"], reverse=True):
            f.write(f"{r['model']}:\n")
            f.write(f"  F1={r['f1']:.4f}  Precision={r['precision']:.4f}  "
                    f"Recall={r['recall']:.4f}  Accuracy={r['accuracy']:.4f}\n\n")
        f.write(f"Best: {best['model']} (F1: {best['f1']:.4f})\n")

    # Step 8: Generate comparison chart
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        models_names = [r["model"] for r in sorted(results, key=lambda r: r["f1"], reverse=True)]
        f1_scores = [r["f1"] for r in sorted(results, key=lambda r: r["f1"], reverse=True)]
        precisions = [r["precision"] for r in sorted(results, key=lambda r: r["f1"], reverse=True)]
        recalls = [r["recall"] for r in sorted(results, key=lambda r: r["f1"], reverse=True)]

        x = np.arange(len(models_names))
        width = 0.25

        fig, ax = plt.subplots(figsize=(10, 6))
        ax.bar(x - width, f1_scores, width, label="F1 Score", color="#2ecc71")
        ax.bar(x, precisions, width, label="Precision", color="#3498db")
        ax.bar(x + width, recalls, width, label="Recall", color="#e74c3c")

        ax.set_ylabel("Score")
        ax.set_title("NetSentinel — Unsupervised Model Comparison (CIC-IDS2017)")
        ax.set_xticks(x)
        ax.set_xticklabels(models_names, rotation=15, ha="right")
        ax.legend()
        ax.set_ylim(0, 1)
        ax.grid(axis="y", alpha=0.3)

        plt.tight_layout()
        plt.savefig("evaluation/model_comparison.png", dpi=150)
        print(f"\n  📈 Chart saved: evaluation/model_comparison.png")
    except Exception as e:
        print(f"\n  ⚠️ Chart generation failed: {e}")

    print(f"  📄 Results saved: evaluation/model_comparison.txt")


if __name__ == "__main__":
    main()

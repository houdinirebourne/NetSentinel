"""
NetSentinel — Anomaly Detector
================================
Isolation Forest-based unsupervised anomaly detection engine.

Supports two modes:
    - Training: Learn baseline of normal network behavior from clean data.
    - Inference: Classify incoming connections as normal or anomalous.
"""

import logging
import os
from datetime import datetime
from typing import Optional, Tuple

import joblib
import numpy as np
import yaml
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger("netsentinel.analysis.detector")


class AnomalyDetector:
    """
    Unsupervised anomaly detection using Isolation Forest.

    The model learns what "normal" network traffic looks like, then
    flags deviations as anomalies — without requiring labeled attack data.
    """

    def __init__(self, config_path: str = "config.yaml"):
        """
        Initialize the anomaly detector with Isolation Forest parameters.

        Args:
            config_path: Path to the config.yaml file.
        """
        with open(config_path, "r") as f:
            self.config = yaml.safe_load(f)

        model_config = self.config.get("model", {})

        # Isolation Forest hyperparameters (configurable via config.yaml)
        self.n_estimators = model_config.get("n_estimators", 100)
        self.contamination = model_config.get("contamination", 0.05)
        self.max_samples = model_config.get("max_samples", "auto")
        self.random_state = model_config.get("random_state", 42)
        self.model_path = model_config.get("model_path", "models/isolation_forest.pkl")
        self.scaler_path = self.model_path.replace(".pkl", "_scaler.pkl")
        self.score_threshold = model_config.get("score_threshold", -0.3)

        # Model instances
        self.model: Optional[IsolationForest] = None
        self.scaler: Optional[StandardScaler] = None
        self.is_trained: bool = False

        # Try to load existing model
        self._load_model()

    def _load_model(self) -> bool:
        """
        Load a previously trained model and scaler from disk.

        Returns:
            True if model was loaded successfully.
        """
        if os.path.exists(self.model_path) and os.path.exists(self.scaler_path):
            try:
                self.model = joblib.load(self.model_path)
                self.scaler = joblib.load(self.scaler_path)
                self.is_trained = True
                logger.info(f"Loaded trained model from {self.model_path}")
                return True
            except Exception as e:
                logger.warning(f"Failed to load model: {e}")
                return False
        return False

    def train(self, X: np.ndarray) -> dict:
        """
        Train the Isolation Forest model on baseline (clean) traffic data.

        Args:
            X: Feature matrix of shape (N, D) — clean traffic only.

        Returns:
            Dictionary with training metadata.
        """
        logger.info(f"Training Isolation Forest on {X.shape[0]} samples, "
                     f"{X.shape[1]} features")
        logger.info(f"  n_estimators:  {self.n_estimators}")
        logger.info(f"  contamination: {self.contamination}")

        # Fit scaler on training data
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)

        # Train Isolation Forest
        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            max_samples=self.max_samples,
            random_state=self.random_state,
            n_jobs=-1,  # Use all CPU cores
        )
        self.model.fit(X_scaled)
        self.is_trained = True

        # Save model and scaler
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        joblib.dump(self.model, self.model_path)
        joblib.dump(self.scaler, self.scaler_path)

        metadata = {
            "trained_at": datetime.now().isoformat(),
            "samples": X.shape[0],
            "features": X.shape[1],
            "n_estimators": self.n_estimators,
            "contamination": self.contamination,
            "model_path": self.model_path,
        }

        logger.info(f"Model trained and saved to {self.model_path}")
        return metadata

    def predict(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        """
        Predict whether connections are normal or anomalous.

        Args:
            X: Feature matrix of shape (N, D) or single vector (D,).

        Returns:
            Tuple of (labels, scores):
                - labels: Array of 1 (normal) or -1 (anomaly)
                - scores: Array of anomaly scores (more negative = more anomalous)
        """
        if not self.is_trained:
            raise RuntimeError(
                "Model is not trained. Call train() first or provide a "
                "pre-trained model at the configured model_path."
            )

        # Handle single sample
        if X.ndim == 1:
            X = X.reshape(1, -1)

        # Scale features
        X_scaled = self.scaler.transform(X)

        # Predict
        labels = self.model.predict(X_scaled)
        scores = self.model.decision_function(X_scaled)

        return labels, scores

    def predict_single(self, feature_vector: np.ndarray) -> dict:
        """
        Predict and return a structured result for a single connection.

        Args:
            feature_vector: Single feature vector of shape (D,).

        Returns:
            Dictionary with prediction results.
        """
        labels, scores = self.predict(feature_vector)

        label = int(labels[0])
        score = float(scores[0])

        # Use score threshold to filter borderline false positives
        # Only flag as anomaly if score is below the threshold
        # (e.g., -0.02 is borderline → NORMAL, -0.5 is clearly anomalous → ANOMALY)
        is_anomaly = (label == -1) and (score < self.score_threshold)

        return {
            "label": label,                          # 1 = normal, -1 = anomaly
            "is_anomaly": is_anomaly,
            "anomaly_score": score,                   # More negative = more anomalous
            "confidence": abs(score),                 # Distance from decision boundary
            "classification": "ANOMALY" if is_anomaly else "NORMAL",
        }

    def retrain(self, X: np.ndarray) -> dict:
        """
        Retrain the model on new baseline data (replaces previous model).

        Args:
            X: New feature matrix for training.

        Returns:
            Training metadata.
        """
        logger.info("Retraining model with new baseline data...")
        return self.train(X)

    def get_model_info(self) -> dict:
        """Return information about the current model state."""
        return {
            "is_trained": self.is_trained,
            "model_path": self.model_path,
            "n_estimators": self.n_estimators,
            "contamination": self.contamination,
            "model_exists": os.path.exists(self.model_path),
        }

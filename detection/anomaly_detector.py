import threading
import time
import os
import numpy as np
import psutil
import joblib
from datetime import datetime
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from storage.database import Database
from utils.logger import setup_logger

logger = setup_logger(__name__)
MODEL_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'models')
os.makedirs(MODEL_DIR, exist_ok=True)

BASELINE_SECONDS = 90   # collect baseline for 90 seconds before training
FEATURE_NAMES = ['CPU%', 'Memory%', 'Connections', 'Processes', 'Upload KB', 'Download KB']


class AnomalyDetector(threading.Thread):
    """
    Zero-day / Unknown Threat Detector using Isolation Forest ML.
    Phase 1: Collects system baseline (CPU, Memory, Network, Processes).
    Phase 2: Trains IsolationForest.
    Phase 3: Real-time anomaly scoring — no signatures needed.
    """

    def __init__(self, event_callback):
        super().__init__(daemon=True)
        self.event_callback = event_callback
        self._running = False
        self._model = None
        self._scaler = StandardScaler()
        self._baseline = []
        self._is_trained = False
        self._db = Database.get_instance()
        self._prev_net = psutil.net_io_counters()
        self._last_score = 0.0

    def run(self):
        self._running = True
        logger.info("Anomaly detector: collecting baseline...")

        # ── Phase 1: Baseline collection ──────────────────────────────
        t0 = time.time()
        while self._running and time.time() - t0 < BASELINE_SECONDS:
            feat = self._features()
            if feat:
                self._baseline.append(feat)
                self._db.insert_baseline(*feat)
            time.sleep(2)

        # ── Phase 2: Train model ───────────────────────────────────────
        if len(self._baseline) >= 10:
            self._train()
        else:
            logger.warning("Not enough baseline data to train anomaly model")

        # ── Phase 3: Real-time detection ──────────────────────────────
        while self._running:
            try:
                if self._is_trained:
                    self._detect()
                    # Periodically retrain to adapt to system changes
                    if len(self._baseline) % 200 == 0 and len(self._baseline) > 10:
                        threading.Thread(target=self._train, daemon=True).start()
            except Exception as e:
                logger.error(f"Anomaly detection error: {e}")
            time.sleep(3)

    def stop(self):
        self._running = False

    def _features(self):
        try:
            net = psutil.net_io_counters()
            sent_kb = max(0, (net.bytes_sent - self._prev_net.bytes_sent) / 1024)
            recv_kb = max(0, (net.bytes_recv - self._prev_net.bytes_recv) / 1024)
            self._prev_net = net
            return [
                psutil.cpu_percent(interval=None),
                psutil.virtual_memory().percent,
                len(psutil.net_connections()),
                len(psutil.pids()),
                sent_kb, recv_kb
            ]
        except Exception as e:
            logger.debug(f"Feature collection failed: {e}")
            return None

    def _train(self):
        try:
            X = np.array(self._baseline)
            X_s = self._scaler.fit_transform(X)
            self._model = IsolationForest(n_estimators=150, contamination=0.05, random_state=42, n_jobs=-1)
            self._model.fit(X_s)
            self._is_trained = True
            joblib.dump(self._model,  os.path.join(MODEL_DIR, 'iforest.pkl'))
            joblib.dump(self._scaler, os.path.join(MODEL_DIR, 'scaler.pkl'))
            logger.info(f"Anomaly model trained on {len(self._baseline)} samples")
        except Exception as e:
            logger.error(f"Model training failed: {e}")

    def _detect(self):
        feat = self._features()
        if not feat:
            return
        X_s = self._scaler.transform([feat])
        score = float(self._model.decision_function(X_s)[0])
        pred  = self._model.predict(X_s)[0]
        self._last_score = score

        if pred == -1 and score < -0.15:
            # Identify which feature deviated most
            means = np.mean(self._baseline[-200:], axis=0)
            stds  = np.std(self._baseline[-200:], axis=0) + 1e-6
            z_scores = [abs(feat[i] - means[i]) / stds[i] for i in range(len(feat))]
            top_idx  = int(np.argmax(z_scores))
            top_feat = FEATURE_NAMES[top_idx]
            confidence = min(95, int(abs(score) * 200))

            self.event_callback({
                'type': 'anomaly', 'subtype': 'behavioral_anomaly',
                'score': score,
                'features': dict(zip(FEATURE_NAMES, feat)),
                'top_deviation': top_feat,
                'confidence': confidence,
                'timestamp': datetime.now().isoformat(),
                'description': (
                    f'Unknown behavioral anomaly (score={score:.3f}). '
                    f'Highest deviation: {top_feat}={feat[top_idx]:.1f}. '
                    f'Possible zero-day threat or novel attack.'
                )
            })

            # Add mild anomalies to baseline to allow model to adapt
            if score > -0.35:
                self._baseline.append(feat)
                if len(self._baseline) > 3000:
                    self._baseline = self._baseline[-1500:]

    @property
    def is_trained(self):
        return self._is_trained

    @property
    def baseline_samples(self):
        return len(self._baseline)

    @property
    def last_score(self):
        return self._last_score

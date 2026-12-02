"""
detector.py - The live AI brain used by the simulator.

For every simulated connection it answers three questions:
  1. Is this connection normal or an attack?        (Random Forest #1)
  2. How sure am I?                                  (probability = confidence)
  3. If it is an attack, which family?               (Random Forest #2: DoS / Probe / R2L / U2R)
"""
import numpy as np
import pandas as pd

from config import FEATURE_COLUMNS
from model import load_bundle


class Detector:
    def __init__(self):
        self.bundle = load_bundle()
        self.detector = self.bundle["detector"]
        self.family_model = self.bundle["family_model"]
        # predictions on small batches are faster on a single core
        for m in (self.detector, self.family_model):
            m.named_steps["classifier"].set_params(n_jobs=1)

    def classify(self, records):
        """records: list of dicts with the 41 features. Returns 3 arrays."""
        if not records:
            return np.array([]), np.array([]), np.array([])
        X = pd.DataFrame.from_records(records, columns=FEATURE_COLUMNS)
        p_attack = self.detector.predict_proba(X)[:, 1]
        is_attack = (p_attack >= 0.5).astype(int)
        confidence = np.where(is_attack == 1, p_attack, 1 - p_attack)
        family = np.full(len(records), "normal", dtype=object)
        idx = np.where(is_attack == 1)[0]
        if len(idx):
            family[idx] = self.family_model.predict(X.iloc[idx])
        return is_attack, confidence, family

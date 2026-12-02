"""
train.py - Train the NetSentinel AI.

Training data = NSL-KDD KDDTrain+ (125,973 real connections, 1998)
              + simulated_train   (179,129 connections recorded from OUR network)

Steps
 1. Load both training sets. The TEST sets are not touched here.
 2. Hold back 20 % as a validation set and compare 4 algorithms on it.
 3. Retrain the chosen Random Forest on all training data.
 4. Train a 2nd Random Forest that names the attack family (DoS / Probe / R2L / U2R).
 5. Also train a "baseline" that only saw NSL-KDD - used in evaluate.py to show
    why adding our own network's data (domain adaptation) matters.
 6. Save to models/netsentinel_model.joblib (and models/baseline_nslkdd_only.joblib)

Run:  python train.py        (about 2 minutes)
"""
import json
import time

import pandas as pd
import sklearn
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import GaussianNB
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from config import FEATURE_COLUMNS, MODEL_DIR, RANDOM_STATE, RESULTS_DIR, VALIDATION_SIZE
from data_loader import describe, load_simulated, load_train
from model import make_pipeline, make_random_forest, save_bundle

BASELINE_FILE = MODEL_DIR / "baseline_nslkdd_only.joblib"


def _scores(y_true, y_pred) -> dict:
    return {
        "accuracy": round(accuracy_score(y_true, y_pred), 4),
        "precision": round(precision_score(y_true, y_pred), 4),
        "recall": round(recall_score(y_true, y_pred), 4),
        "f1": round(f1_score(y_true, y_pred), 4),
    }


def compare_models(X_tr, y_tr, X_val, y_val, verbose=True) -> dict:
    """Train 4 candidate algorithms and score them on the validation split."""
    candidates = {
        "Random Forest": make_random_forest(),
        "Decision Tree": DecisionTreeClassifier(random_state=RANDOM_STATE),
        "Logistic Regression": Pipeline([("scale", StandardScaler(with_mean=False)),
                                         ("lr", LogisticRegression(max_iter=1000))]),
        "Naive Bayes": GaussianNB(),
    }
    results = {}
    for name, clf in candidates.items():
        start = time.time()
        pipe = make_pipeline(clf)
        if name == "Naive Bayes":                     # needs a dense matrix
            pipe.named_steps["preprocess"].sparse_threshold = 0
        pipe.fit(X_tr, y_tr)
        results[name] = _scores(y_val, pipe.predict(X_val))
        results[name]["train_seconds"] = round(time.time() - start, 1)
        if verbose:
            r = results[name]
            print(f"  {name:<20} acc={r['accuracy']:.4f}  prec={r['precision']:.4f}  "
                  f"rec={r['recall']:.4f}  f1={r['f1']:.4f}  ({r['train_seconds']}s)")
    return results


def _bundle(df, source, comparison=None):
    X, y = df[FEATURE_COLUMNS], df["is_attack"]
    detector = make_pipeline().fit(X, y)
    attacks = df[df["is_attack"] == 1]
    family_model = make_pipeline().fit(attacks[FEATURE_COLUMNS], attacks["attack_family"])
    return {"detector": detector, "family_model": family_model, "feature_columns": FEATURE_COLUMNS,
            "sklearn_version": sklearn.__version__, "trained_on": source,
            "validation_comparison": comparison or {}}


def train_and_save(verbose=True, compare=True) -> dict:
    kdd = load_train()
    sim = load_simulated("train")
    cols = FEATURE_COLUMNS + ["is_attack", "attack_family", "label"]
    combined = pd.concat([kdd[cols].assign(source="NSL-KDD"), sim[cols].assign(source="simulator")],
                         ignore_index=True)
    if verbose:
        print(describe(combined, "Training data (NSL-KDD + simulator)"))
        print()

    comparison = {}
    if compare:
        X, y = combined[FEATURE_COLUMNS], combined["is_attack"]
        X_tr, X_val, y_tr, y_val = train_test_split(
            X, y, test_size=VALIDATION_SIZE, stratify=y, random_state=RANDOM_STATE)
        if verbose:
            print(f"Algorithm comparison on the validation split ({len(X_val):,} records):")
        comparison = compare_models(X_tr, y_tr, X_val, y_val, verbose)
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        (RESULTS_DIR / "model_comparison_validation.json").write_text(json.dumps(comparison, indent=2))
        print()

    if verbose:
        print("Training final NetSentinel model (NSL-KDD + simulator)...")
    bundle = _bundle(combined, "NSL-KDD KDDTrain+ (125,973) + simulator (179,129)", comparison)
    save_bundle(bundle)

    if verbose:
        print("Training baseline model (NSL-KDD only) for comparison...")
    save_bundle(_bundle(kdd, "NSL-KDD KDDTrain+ only"), BASELINE_FILE)
    if verbose:
        print("Saved -> models/netsentinel_model.joblib and models/baseline_nslkdd_only.joblib")
    return bundle


if __name__ == "__main__":
    train_and_save()

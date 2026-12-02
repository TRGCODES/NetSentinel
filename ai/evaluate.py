"""
evaluate.py - Honest final exam for the AI, on data it has NEVER seen.

Two test sets:
  * KDDTest+        22,544 real connections (contains 17 attack types that are
                    not in the training data - a very hard test)
  * simulated_test  88,172 connections from simulator runs with different
                    random seeds than the training runs

Two models are compared:
  * Baseline   : trained on NSL-KDD only
  * NetSentinel: trained on NSL-KDD + our simulator (domain adaptation)

Outputs (results/):
  metrics.json, classification_report.txt,
  confusion_matrix.png, model_comparison.png, detection_by_attack.png,
  feature_importance.png

Run:  python evaluate.py
"""
import json

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score, roc_auc_score)

from config import FEATURE_COLUMNS, RESULTS_DIR
from data_loader import load_simulated, load_test
from model import load_bundle
from train import BASELINE_FILE

INK, MUTED, GRID = "#1f2937", "#6b7280", "#e5e7eb"
BLUE, GREY = "#2563eb", "#9ca3af"
ATTACK_NAMES = {"neptune": "SYN Flood", "smurf": "ICMP Flood", "portsweep": "Port Scan",
                "ipsweep": "Ping Sweep", "guess_passwd": "Brute-Force"}


def _style(ax, title):
    ax.set_title(title, fontsize=13, color=INK, loc="left", pad=12, fontweight="bold")
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(GRID)
    ax.tick_params(colors=MUTED)


def scores(model, df):
    proba = model["detector"].predict_proba(df[FEATURE_COLUMNS])[:, 1]
    pred = (proba >= 0.5).astype(int)
    y = df["is_attack"].to_numpy()
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return pred, {
        "accuracy": round(accuracy_score(y, pred), 4),
        "precision": round(precision_score(y, pred, zero_division=0), 4),
        "recall": round(recall_score(y, pred), 4),
        "f1": round(f1_score(y, pred), 4),
        "roc_auc": round(roc_auc_score(y, proba), 4),
        "false_positive_rate": round(fp / (fp + tn), 4),
        "confusion_matrix": {"TN": int(tn), "FP": int(fp), "FN": int(fn), "TP": int(tp)},
    }


def plot_confusion(cm, path, title):
    fig, ax = plt.subplots(figsize=(6, 5))
    ax.imshow(cm, cmap="Blues")
    ax.set_xticks([0, 1], ["Normal", "Attack"])
    ax.set_yticks([0, 1], ["Normal", "Attack"])
    ax.set_xlabel("Predicted by AI", color=MUTED)
    ax.set_ylabel("Actual (ground truth)", color=MUTED)
    names = [["True Negative", "False Positive"], ["False Negative", "True Positive"]]
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{cm[i, j]:,}\n{names[i][j]}", ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else INK, fontsize=11)
    _style(ax, title)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def plot_comparison(res, path):
    groups = ["NSL-KDD test", "Simulated network test"]
    keys = ["kddtest", "simtest"]
    x = np.arange(len(groups))
    fig, ax = plt.subplots(figsize=(8, 4.5))
    for k, (model, colour, off) in enumerate((("baseline", GREY, -0.2), ("netsentinel", BLUE, 0.2))):
        vals = [res[model][key]["f1"] * 100 for key in keys]
        bars = ax.bar(x + off, vals, 0.38, color=colour,
                      label="Baseline (NSL-KDD only)" if model == "baseline" else "NetSentinel (NSL-KDD + simulator)")
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 1.5, f"{v:.1f}", ha="center", fontsize=10, color=INK)
    ax.set_xticks(x, groups)
    ax.set_ylim(0, 112)
    ax.set_ylabel("F1-score (%)", color=MUTED)
    ax.yaxis.grid(True, color=GRID)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, loc="upper left", fontsize=9)
    _style(ax, "Effect of training on our own network's traffic")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def plot_by_attack(rates, path):
    names = list(rates["netsentinel"])
    x = np.arange(len(names))
    fig, ax = plt.subplots(figsize=(8.5, 4.5))
    for model, colour, off in (("baseline", GREY, -0.2), ("netsentinel", BLUE, 0.2)):
        vals = [rates[model][n] * 100 for n in names]
        bars = ax.bar(x + off, vals, 0.38, color=colour,
                      label="Baseline (NSL-KDD only)" if model == "baseline" else "NetSentinel")
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 1.5, f"{v:.0f}", ha="center", fontsize=9, color=INK)
    ax.set_xticks(x, names)
    ax.set_ylim(0, 112)
    ax.set_ylabel("Attack connections detected (%)", color=MUTED)
    ax.yaxis.grid(True, color=GRID)
    ax.set_axisbelow(True)
    # legend below the plot so it never covers the bar labels
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.1), ncol=2, fontsize=9)
    _style(ax, "Detection rate per attack - simulated network test")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def plot_feature_importance(detector, path, top=15):
    names = [n.split("__", 1)[1] for n in detector.named_steps["preprocess"].get_feature_names_out()]
    imp = detector.named_steps["classifier"].feature_importances_
    order = np.argsort(imp)[-top:]
    fig, ax = plt.subplots(figsize=(7, 5.5))
    ax.barh([names[i] for i in order], imp[order], color=BLUE)
    ax.set_xlabel("Importance (share of the forest's decisions)", color=MUTED)
    ax.xaxis.grid(True, color=GRID)
    ax.set_axisbelow(True)
    _style(ax, f"Top {top} features the AI relies on")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return [(names[i], round(float(imp[i]), 4)) for i in order[::-1]]


def evaluate(verbose=True):
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    models = {"netsentinel": load_bundle(), "baseline": joblib.load(BASELINE_FILE)}
    tests = {"kddtest": load_test(), "simtest": load_simulated("test")}

    res, preds = {}, {}
    for m_name, m in models.items():
        res[m_name] = {}
        for t_name, df in tests.items():
            preds[(m_name, t_name)], res[m_name][t_name] = scores(m, df)

    sim = tests["simtest"]
    rates = {m: {} for m in models}
    for m in models:
        p = preds[(m, "simtest")]
        for label, nice in ATTACK_NAMES.items():
            mask = (sim["label"] == label).to_numpy()
            rates[m][nice] = round(float(p[mask].mean()), 4)
    normal = (sim["label"] == "normal").to_numpy()
    failed = (sim["outcome"] == "failed").to_numpy()
    p = preds[("netsentinel", "simtest")]
    extra = {
        "fpr_normal_delivered": round(float(p[normal & ~failed].mean()), 4),
        "fpr_normal_failed_during_flood": round(float(p[normal & failed].mean()), 4),
        "n_normal_failed_during_flood": int((normal & failed).sum()),
    }
    caught = (sim["is_attack"] == 1).to_numpy() & (p == 1)
    fam_pred = models["netsentinel"]["family_model"].predict(sim.loc[caught, FEATURE_COLUMNS])
    extra["family_accuracy_on_caught_attacks"] = round(
        float((fam_pred == sim.loc[caught, "attack_family"].to_numpy()).mean()), 4)

    cmd = res["netsentinel"]["simtest"]["confusion_matrix"]
    plot_confusion(np.array([[cmd["TN"], cmd["FP"]], [cmd["FN"], cmd["TP"]]]),
                   RESULTS_DIR / "confusion_matrix.png", "Confusion matrix - simulated network test")
    plot_comparison(res, RESULTS_DIR / "model_comparison.png")
    plot_by_attack(rates, RESULTS_DIR / "detection_by_attack.png")
    top = plot_feature_importance(models["netsentinel"]["detector"], RESULTS_DIR / "feature_importance.png")
    report = classification_report(sim["is_attack"], p, target_names=["normal", "attack"], digits=4)
    (RESULTS_DIR / "classification_report.txt").write_text(
        "NetSentinel - Random Forest on the simulated network test set\n\n" + report)

    metrics = {"models": res, "detection_by_attack_simtest": rates, "simtest_details": extra,
               "top_features": top,
               "validation_comparison": models["netsentinel"].get("validation_comparison", {}),
               "test_sizes": {k: len(v) for k, v in tests.items()}}
    (RESULTS_DIR / "metrics.json").write_text(json.dumps(metrics, indent=2))

    if verbose:
        for m in res:
            for t in res[m]:
                r = res[m][t]
                print(f"{m:<12} on {t:<8} acc={r['accuracy']:.4f} prec={r['precision']:.4f} "
                      f"rec={r['recall']:.4f} f1={r['f1']:.4f} auc={r['roc_auc']:.4f} fpr={r['false_positive_rate']:.4f}")
        print("Detection by attack (simulated test):", json.dumps(rates, indent=1))
        print("Details:", extra)
        print("\nSaved results -> results/")
    return metrics


if __name__ == "__main__":
    evaluate()

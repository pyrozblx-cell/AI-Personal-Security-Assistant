import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def compute_binary_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_score: np.ndarray | None = None,
) -> dict[str, object]:
    """Compute standard binary classification metrics (positive class = 1 = malicious)."""
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(v) for v in cm.ravel())

    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    roc_auc: float | None = None
    pr_auc: float | None = None
    if y_score is not None and len(np.unique(y_true)) == 2:
        roc_auc = round(float(roc_auc_score(y_true, y_score)), 6)
        pr_auc = round(float(average_precision_score(y_true, y_score)), 6)

    return {
        "support": len(y_true),
        "class_distribution": {
            "legitimate_0": int(np.sum(y_true == 0)),
            "malicious_1": int(np.sum(y_true == 1)),
        },
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "false_positive_rate": round(fpr, 6),
        "false_negative_rate": round(fnr, 6),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }

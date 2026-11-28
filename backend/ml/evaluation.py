"""Shared evaluation metrics and reporting helpers for PhishGuard ML models."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)


def compute_classification_metrics(
    y_true: list[str] | np.ndarray,
    y_pred: list[str] | np.ndarray,
    labels: list[str],
    positive_label: str = "phishing",
) -> dict[str, Any]:
    """Compute accuracy, precision, recall, F1, FPR, confusion matrix, and per-class metrics."""
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    total = int(cm.sum())

    per_class: dict[str, dict[str, float | int]] = {}
    for idx, cls_name in enumerate(labels):
        tp = int(cm[idx, idx])
        fp = int(cm[:, idx].sum() - tp)
        fn = int(cm[idx, :].sum() - tp)
        tn = int(total - tp - fp - fn)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec) / (prec + rec) if (prec + rec) > 0 else 0.0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        per_class[cls_name] = {
            "precision": round(float(prec), 4),
            "recall": round(float(rec), 4),
            "f1": round(float(f1), 4),
            "false_positive_rate": round(float(fpr), 4),
            "support": int(tp + fn),
        }

    is_binary = len(labels) == 2 and positive_label in labels
    if is_binary:
        summary_precision = float(
            precision_score(y_true, y_pred, pos_label=positive_label, zero_division=0)
        )
        summary_recall = float(
            recall_score(y_true, y_pred, pos_label=positive_label, zero_division=0)
        )
        summary_f1 = float(
            f1_score(y_true, y_pred, pos_label=positive_label, zero_division=0)
        )
    else:
        summary_precision = float(
            precision_score(y_true, y_pred, average="macro", zero_division=0)
        )
        summary_recall = float(
            recall_score(y_true, y_pred, average="macro", zero_division=0)
        )
        summary_f1 = float(
            f1_score(y_true, y_pred, average="macro", zero_division=0)
        )

    positive_fpr = per_class.get(positive_label, {}).get("false_positive_rate", 0.0)
    return {
        "labels": labels,
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(summary_precision, 4),
        "recall": round(summary_recall, 4),
        "f1": round(summary_f1, 4),
        "false_positive_rate": round(float(positive_fpr), 4),
        "confusion_matrix": cm.tolist(),
        "per_class": per_class,
        "sample_count": total,
    }

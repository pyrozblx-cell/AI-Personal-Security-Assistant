r"""Reproducible phishing URL classifier training and evaluation pipeline.

Usage (from backend/ directory):
    .\.venv\Scripts\python.exe -m app.ml.train_url
"""

import json
import platform
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
import skops
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.ml.artifacts import save_model_artifact
from app.ml.data_prep import (
    PHIUSIIL_LABEL_MAP,
    compute_class_distribution,
    grouped_train_val_test_split,
    prepare_url_dataset,
)
from app.ml.evaluation import compute_binary_metrics
from app.ml.features import URL_FEATURE_NAMES, extract_url_feature_matrix

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DATA_PATH = PROJECT_ROOT / "datasets" / "raw" / "phiusiil" / "PhiUSIIL_Phishing_URL_Dataset.csv"
DEFAULT_PROVENANCE_PATH = PROJECT_ROOT / "datasets" / "provenance" / "phiusiil_urls.json"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "ml-models" / "url-classification"
MODEL_VERSION = "url-v1.0.0"
RANDOM_SEED = 42


def _build_candidates(seed: int) -> dict[str, object]:
    return {
        "logistic_regression": Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "clf",
                    LogisticRegression(
                        max_iter=1000,
                        class_weight="balanced",
                        random_state=seed,
                    ),
                ),
            ]
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=200,
            max_depth=18,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=seed,
            n_jobs=-1,
        ),
        "hist_gradient_boosting": HistGradientBoostingClassifier(
            max_iter=200,
            learning_rate=0.08,
            max_depth=8,
            random_state=seed,
        ),
    }


def _https_distribution(X: np.ndarray, y: np.ndarray) -> dict[str, dict[str, int]]:
    https_idx = URL_FEATURE_NAMES.index("is_https")
    is_https = X[:, https_idx] == 1.0
    return {
        "https_urls": compute_class_distribution(y[is_https]),
        "non_https_urls": compute_class_distribution(y[~is_https]),
    }


def _write_model_card(output_dir: Path, report: dict[str, object]) -> None:
    test_m = report["test_metrics"]
    val_comp = report["validation_comparison"]
    https_m = report["test_subset_https_only"]
    no_https_m = report["test_ablation_without_is_https"]
    cm = test_m["confusion_matrix"]

    rows = "\n".join(
        f"| `{name}` | {m['accuracy']:.4f} | {m['precision']:.4f} | {m['recall']:.4f} | "
        f"{m['f1']:.4f} | {m['roc_auc']:.4f} | {m['pr_auc']:.4f} |"
        for name, m in val_comp.items()
    )

    https_f1 = f"{https_m['f1']:.4f}" if https_m else "N/A"
    https_rec = f"{https_m['recall']:.4f}" if https_m else "N/A"
    https_fp = https_m["confusion_matrix"]["fp"] if https_m else "N/A"
    https_fn = https_m["confusion_matrix"]["fn"] if https_m else "N/A"

    card = f"""# Model Card: Phishing URL Classifier (`{MODEL_VERSION}`)

> **Status:** Trained & evaluated offline (Module 4). **Not yet integrated** into the live API (scheduled for Module 5).

## Dataset & Provenance
- **Dataset:** UCI PhiUSIIL Phishing URL Dataset (CC BY 4.0)
- **Source:** https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
- **Original labels:** `1 = legitimate`, `0 = phishing` (explicitly inverted to canonical `0 = legitimate`, `1 = phishing`).
- **Columns used:** Only raw `URL` and `label`. Webpage HTML/source-code columns are intentionally excluded so inference remains strictly offline (no URL fetching).
- **Cleaned rows:** {report['cleaning_report']['final_rows']:,} (dropped {report['cleaning_report']['dropped_duplicates']:,} duplicates, {report['cleaning_report']['dropped_missing']:,} missing, {report['cleaning_report']['dropped_invalid_label']:,} invalid labels, {report['cleaning_report']['dropped_corrupt']:,} corrupt).
- **Split strategy:** Deterministic grouped stratified split (`StratifiedGroupKFold`, seed `{RANDOM_SEED}`) grouped by registered domain (`eTLD+1`). Zero domain overlap across train/val/test.
  - Train: {report['splits']['train']['rows']:,} rows
  - Validation: {report['splits']['validation']['rows']:,} rows
  - Test (held-out): {report['splits']['test']['rows']:,} rows

## Features ({len(URL_FEATURE_NAMES)} offline lexical/structural features)
`{', '.join(URL_FEATURE_NAMES)}`

## Validation Model Comparison
| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
{rows}

- **Selected model:** `{report['selected_model']}` (chosen strictly by validation F1, tie-broken by PR-AUC).

## Held-Out Test Metrics (Positive Class = `1` Phishing)
- **Accuracy:** {test_m['accuracy']:.4f}
- **Precision:** {test_m['precision']:.4f}
- **Recall:** {test_m['recall']:.4f}
- **F1-score:** {test_m['f1']:.4f}
- **ROC-AUC:** {test_m['roc_auc']:.4f}
- **PR-AUC:** {test_m['pr_auc']:.4f}
- **False Positive Rate:** {test_m['false_positive_rate']:.4f}
- **False Negative Rate:** {test_m['false_negative_rate']:.4f}
- **Confusion Matrix:** `TN={cm['tn']}`, `FP={cm['fp']}`, `FN={cm['fn']}`, `TP={cm['tp']}`

## HTTPS Shortcut Bias Check (Transparency)
In PhiUSIIL, HTTPS usage differs strongly between legitimate and phishing URLs:
- **HTTPS-only test subset:** F1 = {https_f1}, Recall = {https_rec}, FP = {https_fp}, FN = {https_fn}
- **Ablation (selected model retrained WITHOUT `is_https`):** Test F1 = {no_https_m['f1']:.4f}, Precision = {no_https_m['precision']:.4f}, Recall = {no_https_m['recall']:.4f}, PR-AUC = {no_https_m['pr_auc']:.4f}

**Interpretation:** Do not assume HTTPS means safe. When deploying in Module 5, combine ML probabilities with deterministic heuristics (homograph, brand spoofing, dangerous schemes) and monitor real-world `https://` phishing false negatives.

## Serialization & Loading Safety
- Format: `skops` (`model.skops`), avoiding raw `pickle`/`joblib` code-execution risks.
- Load exclusively via `app.ml.artifacts.load_model_artifact()` which verifies SHA-256 checksum and exact `trusted_types` allowlist against `metadata.json`.
"""
    (output_dir / "model_card.md").write_text(card, encoding="utf-8")


def train_and_evaluate(
    data_path: Path = DEFAULT_DATA_PATH,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    seed: int = RANDOM_SEED,
    max_rows: int | None = None,
) -> dict[str, object]:
    raw_df = pd.read_csv(data_path, usecols=["URL", "label"])
    if max_rows is not None and len(raw_df) > max_rows:
        raw_df = raw_df.sample(n=max_rows, random_state=seed).reset_index(drop=True)

    cleaned_df, cleaning_report = prepare_url_dataset(
        raw_df,
        url_col="URL",
        label_col="label",
        label_map=PHIUSIIL_LABEL_MAP,
        dataset_name="phiusiil_urls",
    )

    train_df, val_df, test_df = grouped_train_val_test_split(cleaned_df, seed=seed)

    X_train = extract_url_feature_matrix(train_df["url"].tolist())
    y_train = train_df["label"].to_numpy()
    X_val = extract_url_feature_matrix(val_df["url"].tolist())
    y_val = val_df["label"].to_numpy()
    X_test = extract_url_feature_matrix(test_df["url"].tolist())
    y_test = test_df["label"].to_numpy()

    candidates = _build_candidates(seed)
    val_results: dict[str, dict[str, object]] = {}
    fitted_models: dict[str, object] = {}

    for name, model in candidates.items():
        model.fit(X_train, y_train)
        preds = model.predict(X_val)
        scores = model.predict_proba(X_val)[:, 1]
        val_results[name] = compute_binary_metrics(y_val, preds, scores)
        fitted_models[name] = model

    best_name = max(
        val_results,
        key=lambda n: (float(val_results[n]["f1"]), float(val_results[n]["pr_auc"] or 0.0)),
    )
    best_model = fitted_models[best_name]

    # Evaluate selected model ONCE on held-out test set.
    test_preds = best_model.predict(X_test)
    test_scores = best_model.predict_proba(X_test)[:, 1]
    test_metrics = compute_binary_metrics(y_test, test_preds, test_scores)

    # Diagnostic 1: evaluate on HTTPS-only test subset to expose HTTPS shortcut bias.
    https_idx = URL_FEATURE_NAMES.index("is_https")
    https_mask = X_test[:, https_idx] == 1.0
    https_subset_metrics = (
        compute_binary_metrics(y_test[https_mask], test_preds[https_mask], test_scores[https_mask])
        if np.any(https_mask) and len(np.unique(y_test[https_mask])) >= 1
        else None
    )

    # Diagnostic 2: ablation training the same model family without `is_https`.
    keep_cols = [i for i, name in enumerate(URL_FEATURE_NAMES) if name != "is_https"]
    ablation_model = _build_candidates(seed)[best_name]
    ablation_model.fit(X_train[:, keep_cols], y_train)
    abl_preds = ablation_model.predict(X_test[:, keep_cols])
    abl_scores = ablation_model.predict_proba(X_test[:, keep_cols])[:, 1]
    ablation_metrics = compute_binary_metrics(y_test, abl_preds, abl_scores)

    provenance = (
        json.loads(DEFAULT_PROVENANCE_PATH.read_text(encoding="utf-8"))
        if DEFAULT_PROVENANCE_PATH.exists()
        else None
    )

    metadata = {
        "model_name": "phishing_url_classifier",
        "model_version": MODEL_VERSION,
        "selected_model": best_name,
        "trained_at_utc": datetime.now(UTC).isoformat(),
        "random_seed": seed,
        "label_mapping": {"0": "legitimate", "1": "phishing"},
        "feature_names": list(URL_FEATURE_NAMES),
        "preprocessing": {"offline_only": True, "url_fetcher": False},
        "hyperparameters": best_model.get_params(),
        "environment": {
            "python": platform.python_version(),
            "scikit_learn": sklearn.__version__,
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "skops": skops.__version__,
        },
        "dataset_provenance_sha256": provenance["archive_sha256"] if provenance else None,
        "validation_metrics": val_results[best_name],
        "test_metrics": test_metrics,
    }
    # Ensure hyperparameters are JSON-serializable.
    metadata["hyperparameters"] = {
        k: (v if isinstance(v, (str, int, float, bool, type(None))) else str(v))
        for k, v in metadata["hyperparameters"].items()
    }

    _, _, digest = save_model_artifact(best_model, output_dir, metadata)

    report = {
        "model_version": MODEL_VERSION,
        "artifact_sha256": digest,
        "selected_model": best_name,
        "random_seed": seed,
        "cleaning_report": asdict(cleaning_report),
        "https_distribution_train": _https_distribution(X_train, y_train),
        "https_distribution_test": _https_distribution(X_test, y_test),
        "splits": {
            "train": {"rows": len(train_df), "class_distribution": compute_class_distribution(y_train)},
            "validation": {"rows": len(val_df), "class_distribution": compute_class_distribution(y_val)},
            "test": {"rows": len(test_df), "class_distribution": compute_class_distribution(y_test)},
        },
        "validation_comparison": val_results,
        "test_metrics": test_metrics,
        "test_subset_https_only": https_subset_metrics,
        "test_ablation_without_is_https": ablation_metrics,
    }
    (output_dir / "evaluation_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    _write_model_card(output_dir, report)
    return report


def main() -> None:
    report = train_and_evaluate()
    print(f"URL model trained: {report['selected_model']} ({report['model_version']})")
    print(f"Artifact SHA-256: {report['artifact_sha256']}")
    print("Held-out test metrics:", json.dumps(report["test_metrics"], indent=2))
    print("Ablation without is_https:", json.dumps(report["test_ablation_without_is_https"], indent=2))


if __name__ == "__main__":
    main()

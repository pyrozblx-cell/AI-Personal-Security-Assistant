r"""Reproducible scam/spam message classifier training and evaluation pipeline.

Usage (from backend/ directory):
    .\.venv\Scripts\python.exe -m app.ml.train_message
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
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

from app.ml.artifacts import save_model_artifact
from app.ml.data_prep import (
    SMS_SPAM_LABEL_MAP,
    compute_class_distribution,
    grouped_train_val_test_split,
    prepare_message_dataset,
)
from app.ml.evaluation import compute_binary_metrics
from app.ml.features import preprocess_message

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DATA_PATH = PROJECT_ROOT / "datasets" / "raw" / "sms_spam" / "SMSSpamCollection"
DEFAULT_PROVENANCE_PATH = PROJECT_ROOT / "datasets" / "provenance" / "sms_spam.json"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "ml-models" / "scam-detection"
MODEL_VERSION = "msg-v1.0.0"
RANDOM_SEED = 42


def _make_vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(
        ngram_range=(1, 2),
        min_df=2,
        max_features=20_000,
        sublinear_tf=True,
    )


def _build_candidates(seed: int) -> dict[str, Pipeline]:
    return {
        "tfidf_logreg": Pipeline(
            [
                ("tfidf", _make_vectorizer()),
                (
                    "clf",
                    LogisticRegression(
                        max_iter=1000,
                        class_weight="balanced",
                        C=2.0,
                        random_state=seed,
                    ),
                ),
            ]
        ),
        "tfidf_multinomial_nb": Pipeline(
            [
                ("tfidf", _make_vectorizer()),
                ("clf", MultinomialNB(alpha=0.2)),
            ]
        ),
        "tfidf_linear_svc_calibrated": Pipeline(
            [
                ("tfidf", _make_vectorizer()),
                (
                    "clf",
                    CalibratedClassifierCV(
                        LinearSVC(class_weight="balanced", C=0.5, random_state=seed),
                        cv=3,
                    ),
                ),
            ]
        ),
    }


def _top_linear_terms(pipeline: Pipeline, top_k: int = 15) -> dict[str, list[str]] | None:
    clf = pipeline.named_steps["clf"]
    vectorizer = pipeline.named_steps["tfidf"]
    if not hasattr(clf, "coef_"):
        return None
    feature_names = vectorizer.get_feature_names_out()
    coefs = clf.coef_[0]
    top_pos_idx = np.argsort(coefs)[-top_k:][::-1]
    top_neg_idx = np.argsort(coefs)[:top_k]
    return {
        "malicious_indicators": [str(feature_names[i]) for i in top_pos_idx],
        "legitimate_indicators": [str(feature_names[i]) for i in top_neg_idx],
    }


def _error_summary(texts: list[str], y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, object]:
    lengths = np.asarray([len(t) for t in texts], dtype=np.float64)
    fp_mask = (y_true == 0) & (y_pred == 1)
    fn_mask = (y_true == 1) & (y_pred == 0)
    return {
        "false_positives": {
            "count": int(np.sum(fp_mask)),
            "avg_char_length": round(float(np.mean(lengths[fp_mask])), 1) if np.any(fp_mask) else 0.0,
            "contains_url_token": int(sum("__url__" in texts[i] for i in np.where(fp_mask)[0])),
            "contains_num_token": int(sum("__num__" in texts[i] for i in np.where(fp_mask)[0])),
        },
        "false_negatives": {
            "count": int(np.sum(fn_mask)),
            "avg_char_length": round(float(np.mean(lengths[fn_mask])), 1) if np.any(fn_mask) else 0.0,
            "contains_url_token": int(sum("__url__" in texts[i] for i in np.where(fn_mask)[0])),
            "contains_num_token": int(sum("__num__" in texts[i] for i in np.where(fn_mask)[0])),
        },
    }


def _write_model_card(output_dir: Path, report: dict[str, object]) -> None:
    test_m = report["test_metrics"]
    val_comp = report["validation_comparison"]
    cm = test_m["confusion_matrix"]
    err = report["error_analysis"]

    rows = "\n".join(
        f"| `{name}` | {m['accuracy']:.4f} | {m['precision']:.4f} | {m['recall']:.4f} | "
        f"{m['f1']:.4f} | {m['roc_auc']:.4f} | {m['pr_auc']:.4f} |"
        for name, m in val_comp.items()
    )

    card = f"""# Model Card: Scam / Spam Message Classifier (`{MODEL_VERSION}`)

> **Status:** Trained & evaluated offline (Module 4). **Not yet integrated** into the live API (scheduled for Module 5).

## Dataset & Provenance
- **Dataset:** UCI SMS Spam Collection (CC BY 4.0)
- **Source:** https://archive.ics.uci.edu/dataset/228/sms+spam+collection
- **Original labels:** `ham` → `0` (legitimate), `spam` → `1` (unsolicited/promotional/scam).
- **Cleaned rows:** {report['cleaning_report']['final_rows']:,} (dropped {report['cleaning_report']['dropped_duplicates']:,} duplicates, {report['cleaning_report']['dropped_missing']:,} missing, {report['cleaning_report']['dropped_invalid_label']:,} invalid labels, {report['cleaning_report']['dropped_corrupt']:,} corrupt).
- **Split strategy:** Deterministic grouped stratified split (`StratifiedGroupKFold`, seed `{RANDOM_SEED}`) grouped by normalized message template (URLs/numbers masked). Prevents duplicate and near-duplicate template leakage.
  - Train: {report['splits']['train']['rows']:,} rows
  - Validation: {report['splits']['validation']['rows']:,} rows
  - Test (held-out): {report['splits']['test']['rows']:,} rows

## Preprocessing
Messages are normalized using `app.ml.features.preprocess_message` (lowercasing; masking URLs → `__url__`, emails → `__email__`, currency amounts → `__money__`, long digit runs → `__num__`). TF-IDF (`ngram_range=(1,2)`, `min_df=2`, `max_features=20000`, `sublinear_tf=True`) is fit strictly on the training split inside `sklearn.pipeline.Pipeline`.

## Validation Model Comparison
| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
{rows}

- **Selected model:** `{report['selected_model']}` (chosen strictly by validation F1, tie-broken by PR-AUC).

## Held-Out Test Metrics (Positive Class = `1` Spam/Scam)
- **Accuracy:** {test_m['accuracy']:.4f}
- **Precision:** {test_m['precision']:.4f}
- **Recall:** {test_m['recall']:.4f}
- **F1-score:** {test_m['f1']:.4f}
- **ROC-AUC:** {test_m['roc_auc']:.4f}
- **PR-AUC:** {test_m['pr_auc']:.4f}
- **False Positive Rate:** {test_m['false_positive_rate']:.4f}
- **False Negative Rate:** {test_m['false_negative_rate']:.4f}
- **Confusion Matrix:** `TN={cm['tn']}`, `FP={cm['fp']}`, `FN={cm['fn']}`, `TP={cm['tp']}`

## Error Analysis (PII-Safe Aggregate Counts)
- **False Positives:** {err['false_positives']['count']} (avg length {err['false_positives']['avg_char_length']} chars; contains URL token: {err['false_positives']['contains_url_token']}; contains number token: {err['false_positives']['contains_num_token']})
- **False Negatives:** {err['false_negatives']['count']} (avg length {err['false_negatives']['avg_char_length']} chars; contains URL token: {err['false_negatives']['contains_url_token']}; contains number token: {err['false_negatives']['contains_num_token']})

## Known Limitations
- Dataset originates from ~2011 English SMS traffic; `spam` mixes commercial marketing with scams.
- Does not represent modern bank/UPI phishing, email BEC, WhatsApp scams, or non-English messages.
- Short or ambiguous messages lacking URL/numeric cues remain harder for bag-of-n-grams models.

## Serialization & Loading Safety
- Format: `skops` (`model.skops`), containing only standard scikit-learn objects (no custom pickled functions).
- Load exclusively via `app.ml.artifacts.load_model_artifact()` with SHA-256 and `trusted_types` verification.
"""
    (output_dir / "model_card.md").write_text(card, encoding="utf-8")


def train_and_evaluate(
    data_path: Path = DEFAULT_DATA_PATH,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    seed: int = RANDOM_SEED,
) -> dict[str, object]:
    raw_df = pd.read_csv(
        data_path,
        sep="\t",
        header=None,
        names=["label", "message"],
        encoding="utf-8",
        on_bad_lines="skip",
    )

    cleaned_df, cleaning_report = prepare_message_dataset(
        raw_df,
        text_col="message",
        label_col="label",
        label_map=SMS_SPAM_LABEL_MAP,
        dataset_name="sms_spam",
    )

    train_df, val_df, test_df = grouped_train_val_test_split(cleaned_df, seed=seed)

    # Apply stateless text normalization prior to TF-IDF so the saved skops pipeline
    # contains zero custom Python callable references.
    X_train = [preprocess_message(t) for t in train_df["message"].tolist()]
    y_train = train_df["label"].to_numpy()
    X_val = [preprocess_message(t) for t in val_df["message"].tolist()]
    y_val = val_df["label"].to_numpy()
    X_test = [preprocess_message(t) for t in test_df["message"].tolist()]
    y_test = test_df["label"].to_numpy()

    candidates = _build_candidates(seed)
    val_results: dict[str, dict[str, object]] = {}
    fitted_models: dict[str, Pipeline] = {}

    for name, pipeline in candidates.items():
        pipeline.fit(X_train, y_train)
        preds = pipeline.predict(X_val)
        scores = pipeline.predict_proba(X_val)[:, 1]
        val_results[name] = compute_binary_metrics(y_val, preds, scores)
        fitted_models[name] = pipeline

    best_name = max(
        val_results,
        key=lambda n: (float(val_results[n]["f1"]), float(val_results[n]["pr_auc"] or 0.0)),
    )
    best_model = fitted_models[best_name]

    test_preds = best_model.predict(X_test)
    test_scores = best_model.predict_proba(X_test)[:, 1]
    test_metrics = compute_binary_metrics(y_test, test_preds, test_scores)

    provenance = (
        json.loads(DEFAULT_PROVENANCE_PATH.read_text(encoding="utf-8"))
        if DEFAULT_PROVENANCE_PATH.exists()
        else None
    )

    metadata = {
        "model_name": "scam_message_classifier",
        "model_version": MODEL_VERSION,
        "selected_model": best_name,
        "trained_at_utc": datetime.now(UTC).isoformat(),
        "random_seed": seed,
        "label_mapping": {"0": "legitimate_ham", "1": "spam_scam"},
        "preprocessing": {
            "preprocessor": "app.ml.features.preprocess_message",
            "tfidf_ngram_range": [1, 2],
            "tfidf_min_df": 2,
            "tfidf_max_features": 20_000,
            "tfidf_sublinear_tf": True,
        },
        "hyperparameters": {
            k: (v if isinstance(v, (str, int, float, bool, type(None))) else str(v))
            for k, v in best_model.get_params().items()
        },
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

    _, _, digest = save_model_artifact(best_model, output_dir, metadata)

    report = {
        "model_version": MODEL_VERSION,
        "artifact_sha256": digest,
        "selected_model": best_name,
        "random_seed": seed,
        "cleaning_report": asdict(cleaning_report),
        "splits": {
            "train": {"rows": len(train_df), "class_distribution": compute_class_distribution(y_train)},
            "validation": {"rows": len(val_df), "class_distribution": compute_class_distribution(y_val)},
            "test": {"rows": len(test_df), "class_distribution": compute_class_distribution(y_test)},
        },
        "validation_comparison": val_results,
        "test_metrics": test_metrics,
        "error_analysis": _error_summary(X_test, y_test, test_preds),
        "top_terms": _top_linear_terms(best_model),
    }
    (output_dir / "evaluation_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    _write_model_card(output_dir, report)
    return report


def main() -> None:
    report = train_and_evaluate()
    print(f"Message model trained: {report['selected_model']} ({report['model_version']})")
    print(f"Artifact SHA-256: {report['artifact_sha256']}")
    print("Held-out test metrics:", json.dumps(report["test_metrics"], indent=2))


if __name__ == "__main__":
    main()

r"""Fail-fast verification for dataset provenance, isolation, and trained ML artifacts.

Usage (from backend/ directory):
    python -m app.ml.verify_artifacts --datasets-only
    python -m app.ml.verify_artifacts --check-models
"""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer

from app.ml.data_prep import (
    PHIUSIIL_LABEL_MAP,
    SMS_SPAM_LABEL_MAP,
    canonicalize_url,
    grouped_train_val_test_split,
    normalize_message_for_dedup,
    prepare_message_dataset,
    prepare_url_dataset,
)
from app.ml.features import extract_url_feature_matrix, preprocess_message

PROJECT_ROOT = Path(__file__).resolve().parents[3]
RAW_DIR = PROJECT_ROOT / "datasets" / "raw"
PROVENANCE_DIR = PROJECT_ROOT / "datasets" / "provenance"
MODELS_DIR = PROJECT_ROOT / "ml-models"

# Reference SHA-256 digests recorded when both CC BY 4.0 UCI datasets were retrieved.
EXPECTED_ARCHIVE_SHA256 = {
    "sms_spam": "1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3",
    "phiusiil_urls": "0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a",
}


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _append_summary(lines: list[str]) -> None:
    summary_path = os.getenv("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    with Path(summary_path).open("a", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def verify_datasets_and_isolation() -> None:
    summary = ["## Dataset Provenance & Isolation Checks"]

    for key, expected_archive_hash in EXPECTED_ARCHIVE_SHA256.items():
        prov_path = PROVENANCE_DIR / f"{key}.json"
        if not prov_path.is_file():
            raise FileNotFoundError(f"Missing provenance file: {prov_path}")
        prov = json.loads(prov_path.read_text(encoding="utf-8"))

        if prov.get("license") != "CC BY 4.0":
            raise AssertionError(f"Unexpected license for {key}: {prov.get('license')}")

        expected_label_map = (
            SMS_SPAM_LABEL_MAP
            if key == "sms_spam"
            else {str(k): v for k, v in PHIUSIIL_LABEL_MAP.items()}
        )
        if prov.get("canonical_label_mapping") != expected_label_map:
            raise AssertionError(
                f"Label mapping mismatch for {key}: "
                f"expected {expected_label_map}, got {prov.get('canonical_label_mapping')}"
            )

        zip_path = RAW_DIR / prov["zip_filename"]
        if not zip_path.is_file():
            raise FileNotFoundError(f"Missing downloaded archive: {zip_path}")
        actual_zip_hash = _sha256_file(zip_path)
        if actual_zip_hash != prov["archive_sha256"]:
            raise AssertionError(f"Archive SHA-256 mismatch vs provenance for {key}")
        if actual_zip_hash != expected_archive_hash:
            raise AssertionError(
                f"Archive SHA-256 changed upstream for {key}: "
                f"expected {expected_archive_hash}, got {actual_zip_hash}"
            )

        extract_dir = RAW_DIR / prov["extract_subdir"]
        for rel, recorded_hash in prov.get("extracted_file_sha256", {}).items():
            file_path = extract_dir / rel
            if not file_path.is_file():
                raise FileNotFoundError(f"Missing extracted file: {file_path}")
            actual_hash = _sha256_file(file_path)
            if actual_hash != recorded_hash:
                raise AssertionError(f"Extracted file SHA-256 mismatch: {file_path}")

        print(f"OK provenance & SHA-256 verified for {key} ({actual_zip_hash[:12]}...)")
        summary.append(f"- `{key}` archive SHA-256 verified: `{actual_zip_hash}` (`{prov['license']}`)")

    # Verify SMS cleaning, leakage-free splitting, determinism, and TF-IDF vocabulary isolation.
    sms_raw = pd.read_csv(
        RAW_DIR / "sms_spam" / "SMSSpamCollection",
        sep="\t",
        header=None,
        names=["label", "message"],
        encoding="utf-8",
        on_bad_lines="skip",
    )
    sms_clean, sms_rep = prepare_message_dataset(sms_raw, label_map=SMS_SPAM_LABEL_MAP, dataset_name="sms_spam")
    st, sv, se = grouped_train_val_test_split(sms_clean, seed=42)
    st2, sv2, se2 = grouped_train_val_test_split(sms_clean, seed=42)
    assert st["message"].equals(st2["message"]) and sv["message"].equals(sv2["message"]) and se["message"].equals(se2["message"])

    for name, a, b in (("train/val", st, sv), ("train/test", st, se), ("val/test", sv, se)):
        if set(a["group"]) & set(b["group"]):
            raise AssertionError(f"SMS template group leakage detected between {name}")
        norm_a = set(a["message"].map(normalize_message_for_dedup))
        norm_b = set(b["message"].map(normalize_message_for_dedup))
        if norm_a & norm_b:
            raise AssertionError(f"SMS normalized message leakage detected between {name}")

    X_tr = [preprocess_message(t) for t in st["message"]]
    X_te = [preprocess_message(t) for t in se["message"]]
    vec = TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=20_000, sublinear_tf=True)
    vec.fit(X_tr)
    tr_tokens = set(re.findall(r"\b[a-z]{4,}\b", " ".join(X_tr)))
    te_tokens = set(re.findall(r"\b[a-z]{4,}\b", " ".join(X_te)))
    leaked = [tok for tok in (te_tokens - tr_tokens) if tok in vec.vocabulary_]
    if leaked:
        raise AssertionError(f"Test-only tokens leaked into TF-IDF vocabulary: {leaked[:10]}")
    print(f"OK SMS isolation verified: {sms_rep.final_rows} clean rows, 0 overlaps, 0 leaked vocab tokens")

    # Verify PhiUSIIL cleaning, domain-grouped leakage prevention, and split determinism.
    url_raw = pd.read_csv(RAW_DIR / "phiusiil" / "PhiUSIIL_Phishing_URL_Dataset.csv", usecols=["URL", "label"])
    url_clean, url_rep = prepare_url_dataset(url_raw, label_map=PHIUSIIL_LABEL_MAP, dataset_name="phiusiil_urls")
    ut, uv, ue = grouped_train_val_test_split(url_clean, seed=42)
    ut2, uv2, ue2 = grouped_train_val_test_split(url_clean, seed=42)
    assert ut["url"].equals(ut2["url"]) and uv["url"].equals(uv2["url"]) and ue["url"].equals(ue2["url"])

    for name, a, b in (("train/val", ut, uv), ("train/test", ut, ue), ("val/test", uv, ue)):
        if set(a["group"]) & set(b["group"]):
            raise AssertionError(f"PhiUSIIL domain group leakage detected between {name}")
        canon_a = set(a["url"].map(canonicalize_url))
        canon_b = set(b["url"].map(canonicalize_url))
        if canon_a & canon_b:
            raise AssertionError(f"PhiUSIIL canonical URL leakage detected between {name}")

    print(f"OK PhiUSIIL isolation verified: {url_rep.final_rows} clean rows, 0 domain/URL overlaps")
    summary.append(f"- SMS clean rows: `{sms_rep.final_rows}` (`train={len(st)}`, `val={len(sv)}`, `test={len(se)}`), `0` group/vocab leaks")
    summary.append(f"- PhiUSIIL clean rows: `{url_rep.final_rows}` (`train={len(ut)}`, `val={len(uv)}`, `test={len(ue)}`), `0` domain/URL leaks")
    summary.append("")
    _append_summary(summary)


# Explicit caller-side allowlist of reviewed skops-reported types per model artifact.
# Never auto-trust arbitrary types solely because metadata.json lists them.
APPROVED_MODEL_TYPES: dict[str, frozenset[str]] = {
    "url-classification": frozenset(
        {"sklearn.ensemble._hist_gradient_boosting.predictor.TreePredictor"}
    ),
    "scam-detection": frozenset(
        {
            "sklearn.calibration._CalibratedClassifier",
            "sklearn.calibration._SigmoidCalibration",
        }
    ),
}


def verify_model_artifacts() -> None:
    from app.ml.artifacts import load_model_artifact, predict_binary

    required_files = ("model.skops", "metadata.json", "evaluation_report.json", "model_card.md")
    summary = ["## Trained Model Artifact Verification"]

    for subdir, task_type in (("url-classification", "url"), ("scam-detection", "message")):
        artifact_dir = MODELS_DIR / subdir
        for filename in required_files:
            path = artifact_dir / filename
            if not path.is_file() or path.stat().st_size == 0:
                raise FileNotFoundError(f"Missing or empty artifact file: {path}")

        model, metadata = load_model_artifact(
            artifact_dir,
            approved_types=APPROVED_MODEL_TYPES[subdir],
        )
        report = json.loads((artifact_dir / "evaluation_report.json").read_text(encoding="utf-8"))

        if task_type == "url":
            features = extract_url_feature_matrix(["https://example.org", "http://192.168.1.1/login"])
            preds = predict_binary(model, features, metadata, positive_label="phishing", negative_label="legitimate")
        else:
            texts = [preprocess_message("Hello, see you tomorrow"), preprocess_message("URGENT claim free prize call 999999")]
            preds = predict_binary(model, texts, metadata, positive_label="spam_scam", negative_label="legitimate")

        if len(preds) != 2:
            raise AssertionError(f"Unexpected smoke-test prediction count for {subdir}")
        for pred in preds:
            prob = pred["probability_malicious"]
            if prob is None or not (0.0 <= float(prob) <= 1.0):
                raise AssertionError(f"Invalid probability output from {subdir}: {prob}")

        test_m = report["test_metrics"]
        cm = test_m["confusion_matrix"]
        print(
            f"OK {subdir}: model={report['selected_model']} sha256={metadata['artifact_sha256']} "
            f"F1={test_m['f1']:.4f} PR-AUC={test_m['pr_auc']:.4f} ROC-AUC={test_m['roc_auc']:.4f}"
        )
        summary.extend(
            [
                f"### `{subdir}`",
                f"- Selected model: `{report['selected_model']}` (`{report['model_version']}`)",
                f"- Artifact SHA-256: `{metadata['artifact_sha256']}`",
                f"- Held-out test: Accuracy `{test_m['accuracy']:.4f}`, Precision `{test_m['precision']:.4f}`, Recall `{test_m['recall']:.4f}`, F1 `{test_m['f1']:.4f}`, ROC-AUC `{test_m['roc_auc']:.4f}`, PR-AUC `{test_m['pr_auc']:.4f}`",
                f"- Confusion matrix: `TN={cm['tn']}`, `FP={cm['fp']}`, `FN={cm['fn']}`, `TP={cm['tp']}`",
                "",
            ]
        )
        if task_type == "url":
            abl = report["test_ablation_without_is_https"]
            summary.insert(
                -1,
                f"- Ablation (without `is_https`): F1 `{abl['f1']:.4f}`, Precision `{abl['precision']:.4f}`, Recall `{abl['recall']:.4f}`, PR-AUC `{abl['pr_auc']:.4f}`",
            )

    _append_summary(summary)


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify Module 4 datasets and ML artifacts.")
    parser.add_argument("--datasets-only", action="store_true", help="Verify datasets and isolation only.")
    parser.add_argument("--check-models", action="store_true", help="Verify trained model artifacts and reports.")
    args = parser.parse_args()

    if args.datasets_only:
        verify_datasets_and_isolation()
        return
    if args.check_models:
        verify_model_artifacts()
        return

    verify_datasets_and_isolation()
    verify_model_artifacts()


if __name__ == "__main__":
    main()

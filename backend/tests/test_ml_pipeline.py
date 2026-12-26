import json
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from app.ml.data_prep import (
    PHIUSIIL_LABEL_MAP,
    SMS_SPAM_LABEL_MAP,
    grouped_train_val_test_split,
    normalize_message_label,
    normalize_url_label,
    prepare_message_dataset,
    prepare_url_dataset,
)
from app.ml.download_datasets import safe_extract_zip
from app.ml.evaluation import compute_binary_metrics
from app.ml.features import (
    URL_FEATURE_NAMES,
    extract_url_feature_matrix,
    extract_url_features,
    preprocess_message,
)

# --- 1. Label normalization & validation ---


def test_normalize_url_label_inverts_phiusiil_convention():
    # UCI PhiUSIIL: 1 = legitimate -> 0, 0 = phishing -> 1.
    assert normalize_url_label(1, PHIUSIIL_LABEL_MAP) == 0
    assert normalize_url_label(0, PHIUSIIL_LABEL_MAP) == 1
    assert normalize_url_label("1", PHIUSIIL_LABEL_MAP) == 0
    assert normalize_url_label("invalid", PHIUSIIL_LABEL_MAP) is None
    assert normalize_url_label(99, PHIUSIIL_LABEL_MAP) is None
    assert normalize_url_label(None, PHIUSIIL_LABEL_MAP) is None


def test_normalize_message_label():
    assert normalize_message_label("ham", SMS_SPAM_LABEL_MAP) == 0
    assert normalize_message_label(" SPAM ", SMS_SPAM_LABEL_MAP) == 1
    assert normalize_message_label("unknown", SMS_SPAM_LABEL_MAP) is None
    assert normalize_message_label(None, SMS_SPAM_LABEL_MAP) is None


def test_prepare_url_dataset_missing_columns_raises():
    with pytest.raises(ValueError, match="Missing required columns"):
        prepare_url_dataset(pd.DataFrame({"link": ["https://example.org"]}))


def test_prepare_message_dataset_missing_columns_raises():
    with pytest.raises(ValueError, match="Missing required columns"):
        prepare_message_dataset(pd.DataFrame({"text": ["hello"]}))


# --- 2. Duplicate removal & cleaning ---


def test_prepare_url_dataset_cleans_and_deduplicates():
    df = pd.DataFrame(
        {
            "URL": [
                "https://Example.ORG/login",
                "https://example.org:443/login",  # canonical duplicate
                None,
                "   ",
                "https://evil.example/a",
                "https://good.example/b",
            ],
            "label": [1, 1, 0, 0, 0, 77],  # 77 is invalid label
        }
    )
    cleaned, report = prepare_url_dataset(df)
    assert report.total_raw_rows == 6
    assert report.dropped_missing == 1
    assert report.dropped_corrupt == 1
    assert report.dropped_duplicates == 1
    assert report.dropped_invalid_label == 1
    assert report.final_rows == 2
    assert set(cleaned["label"].tolist()) == {0, 1}


def test_prepare_message_dataset_cleans_and_deduplicates():
    df = pd.DataFrame(
        {
            "label": ["ham", "HAM", "spam", "spam", "bad", "ham"],
            "message": [
                "Hello friend!",
                "  hello   friend! ",  # duplicate after normalization
                "Win $1000 now at http://bad.example",
                None,
                "Some text",
                "x",  # too short / corrupt
            ],
        }
    )
    _cleaned, report = prepare_message_dataset(df)
    assert report.dropped_missing == 1
    assert report.dropped_corrupt == 1
    assert report.dropped_invalid_label == 1
    assert report.dropped_duplicates == 1
    assert report.final_rows == 2


# --- 3. Train/val/test leakage prevention & determinism ---


def test_grouped_split_prevents_domain_and_template_leakage():
    urls = []
    labels = []
    for i in range(25):
        dom = f"site{i}.example"
        # Two URLs per domain — both MUST land in the same split.
        urls.extend([f"https://{dom}/page1", f"https://{dom}/page2"])
        labels.extend([0 if i % 2 == 0 else 1, 0 if i % 2 == 0 else 1])

    cleaned, _ = prepare_url_dataset(pd.DataFrame({"URL": urls, "label": labels}))
    train1, val1, test1 = grouped_train_val_test_split(cleaned, seed=42)
    train2, val2, test2 = grouped_train_val_test_split(cleaned, seed=42)

    assert not (set(train1["group"]) & set(val1["group"]))
    assert not (set(train1["group"]) & set(test1["group"]))
    assert not (set(val1["group"]) & set(test1["group"]))

    # Exact reproducibility with fixed seed.
    assert train1["url"].tolist() == train2["url"].tolist()
    assert val1["url"].tolist() == val2["url"].tolist()
    assert test1["url"].tolist() == test2["url"].tolist()


def test_near_duplicate_messages_grouped_together():
    msgs = [
        "Urgent call 111111 now to claim your prize",
        "Urgent call 222222 now to claim your prize",
        "Urgent call 333333 now to claim your prize",
    ] + [f"Normal meeting note number {i} for project alpha" for i in range(30)]
    labels = ["spam"] * 3 + ["ham"] * 30
    cleaned, _ = prepare_message_dataset(pd.DataFrame({"label": labels, "message": msgs}))
    spam_groups = cleaned.loc[cleaned["label"] == 1, "group"].unique()
    assert len(spam_groups) == 1


# --- 4. Feature extraction & text preprocessing ---


def test_extract_url_features_structure_and_values():
    feat = extract_url_features("https://sub.evilpaypal.com/login?id=123&a=1")
    assert tuple(feat.keys()) == URL_FEATURE_NAMES
    assert feat["is_https"] == 1.0
    assert feat["has_suspicious_keyword"] == 1.0
    assert feat["has_non_official_brand_token"] == 1.0
    assert feat["num_query_params"] == 2.0
    assert feat["num_subdomains"] == 1.0
    assert feat["is_ip_address"] == 0.0

    ip_feat = extract_url_features("http://[::1]:9000/admin")
    assert ip_feat["is_https"] == 0.0
    assert ip_feat["is_ip_address"] == 1.0
    assert ip_feat["has_unusual_port"] == 1.0

    malformed = extract_url_features("http://[::1")
    assert len(malformed) == len(URL_FEATURE_NAMES)


def test_extract_url_feature_matrix_shape():
    matrix = extract_url_feature_matrix(["https://example.org", "http://192.168.1.1/login"])
    assert matrix.shape == (2, len(URL_FEATURE_NAMES))
    assert matrix.dtype == np.float64


def test_preprocess_message_masks_urls_emails_money_and_numbers():
    processed = preprocess_message(
        "Send $500 to support@example.org or visit https://bad.example/x OTP 987654"
    )
    assert "__url__" in processed
    assert "__email__" in processed
    assert "__money__" in processed
    assert "__num__" in processed
    assert "987654" not in processed
    assert "support@example.org" not in processed


# --- 5. Evaluation metrics & safe archive extraction ---


def test_compute_binary_metrics():
    y_true = np.array([0, 0, 1, 1])
    y_pred = np.array([0, 1, 1, 1])
    y_score = np.array([0.1, 0.6, 0.8, 0.9])
    metrics = compute_binary_metrics(y_true, y_pred, y_score)
    assert metrics["support"] == 4
    assert metrics["confusion_matrix"] == {"tn": 1, "fp": 1, "fn": 0, "tp": 2}
    assert metrics["accuracy"] == 0.75
    assert metrics["recall"] == 1.0
    assert metrics["roc_auc"] is not None
    assert metrics["pr_auc"] is not None


def test_safe_extract_zip_blocks_path_traversal(tmp_path: Path):
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../escape.txt", "boom")

    with pytest.raises(ValueError, match="path traversal"):
        safe_extract_zip(evil_zip, tmp_path / "out")


# --- 6. Message baseline training using MultinomialNB (works without blocked DLLs) ---


def test_tfidf_multinomial_nb_pipeline_fits_and_predicts():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.naive_bayes import MultinomialNB
    from sklearn.pipeline import Pipeline

    texts = [preprocess_message(f"hello friend meeting at {i}") for i in range(15)] + [
        preprocess_message(f"urgent win free prize call 999999{i} now") for i in range(15)
    ]
    y_msg = np.array([0] * 15 + [1] * 15)
    pipe = Pipeline([("tfidf", TfidfVectorizer(ngram_range=(1, 2))), ("clf", MultinomialNB(alpha=0.2))])
    pipe.fit(texts, y_msg)
    probs = pipe.predict_proba(texts[:2])[:, 1]
    assert probs.shape == (2,)
    assert np.all((probs >= 0.0) & (probs <= 1.0))


# --- 7. Full model training & skops serialization tests (require unblocked sklearn/skops DLLs) ---


def _require_full_sklearn_and_skops() -> None:
    try:
        import sklearn.linear_model  # noqa: F401
        import skops.io  # noqa: F401
    except ImportError as exc:
        pytest.skip(f"Blocked by local environment policy: {exc}")


def test_url_and_message_training_serialization_and_prediction(tmp_path: Path):
    _require_full_sklearn_and_skops()
    from app.ml.artifacts import load_model_artifact, predict_binary, save_model_artifact
    from app.ml.train_message import _build_candidates as build_message_candidates
    from app.ml.train_url import _build_candidates as build_url_candidates

    urls = [f"https://example{i}.org/home" for i in range(20)] + [
        f"http://192.168.1.{i}/login?verify=1&user={i}" for i in range(20)
    ]
    y_url = np.array([0] * 20 + [1] * 20)
    X_url = extract_url_feature_matrix(urls)

    url_model = build_url_candidates(seed=42)["logistic_regression"]
    url_model.fit(X_url, y_url)

    _, _, digest = save_model_artifact(url_model, tmp_path / "url", {"model_version": "test-url-1"})
    loaded, meta = load_model_artifact(tmp_path / "url", expected_sha256=digest)
    preds = predict_binary(loaded, X_url[:2], meta, positive_label="phishing", negative_label="legitimate")
    assert len(preds) == 2
    assert set(preds[0].keys()) == {
        "label",
        "label_name",
        "probability_malicious",
        "model_version",
        "artifact_sha256",
    }

    texts = [preprocess_message(f"hello friend meeting at {i}") for i in range(15)] + [
        preprocess_message(f"urgent win free prize call 999999{i} now") for i in range(15)
    ]
    y_msg = np.array([0] * 15 + [1] * 15)
    msg_model = build_message_candidates(seed=42)["tfidf_logreg"]
    msg_model.fit(texts, y_msg)
    save_model_artifact(msg_model, tmp_path / "msg", {"model_version": "test-msg-1"})
    loaded_msg, meta_msg = load_model_artifact(tmp_path / "msg")
    msg_preds = predict_binary(loaded_msg, texts[:2], meta_msg, positive_label="spam_scam", negative_label="legitimate")
    assert msg_preds[0]["label"] in {0, 1}


def test_load_model_artifact_rejects_tampered_checksum(tmp_path: Path):
    _require_full_sklearn_and_skops()
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    from app.ml.artifacts import load_model_artifact, save_model_artifact

    model = Pipeline([("scaler", StandardScaler()), ("clf", LogisticRegression())])
    model.fit(np.array([[0.0], [1.0], [2.0], [3.0]]), np.array([0, 0, 1, 1]))
    model_path, _, _ = save_model_artifact(model, tmp_path, {"model_version": "tamper-test"})

    model_path.write_bytes(model_path.read_bytes() + b"tampered")
    with pytest.raises(ValueError, match="SHA-256"):
        load_model_artifact(tmp_path)


class _CustomThresholdWrapper:
    """Module-level custom type used to verify skops untrusted-type enforcement."""

    def __init__(self, estimator, threshold: float = 0.5) -> None:
        self.estimator = estimator
        self.threshold = threshold


def test_load_model_artifact_rejects_unexpected_trusted_types(tmp_path: Path):
    _require_full_sklearn_and_skops()
    import skops.io as sio
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    from app.ml.artifacts import load_model_artifact, save_model_artifact

    base_model = Pipeline([("scaler", StandardScaler()), ("clf", LogisticRegression())])
    base_model.fit(np.array([[0.0], [1.0], [2.0], [3.0]]), np.array([0, 0, 1, 1]))
    wrapped = _CustomThresholdWrapper(base_model, threshold=0.5)
    model_path, meta_path, digest = save_model_artifact(
        wrapped, tmp_path, {"model_version": "types-test"}
    )

    # Confirm the fixture genuinely introduces at least one untrusted type in skops.
    detected_untrusted = sio.get_untrusted_types(file=model_path)
    assert detected_untrusted, "Test fixture must contain at least one skops untrusted type."
    assert any("_CustomThresholdWrapper" in t for t in detected_untrusted)

    # 1. Even if listed in metadata.json, arbitrary types must NOT be auto-trusted.
    with pytest.raises(ValueError, match="unapproved types"):
        load_model_artifact(tmp_path, expected_sha256=digest)

    # 2. Removing the required type from metadata["trusted_types"] must reject the artifact.
    original_meta = json.loads(meta_path.read_text(encoding="utf-8"))
    stripped_meta = {**original_meta, "trusted_types": []}
    meta_path.write_text(json.dumps(stripped_meta), encoding="utf-8")
    with pytest.raises(ValueError, match="unexpected types"):
        load_model_artifact(tmp_path, expected_sha256=digest, approved_types=detected_untrusted)

    # 3. Loading succeeds only when metadata declares the type AND the caller approves it.
    meta_path.write_text(json.dumps(original_meta), encoding="utf-8")
    loaded, _ = load_model_artifact(
        tmp_path, expected_sha256=digest, approved_types=detected_untrusted
    )
    assert isinstance(loaded, _CustomThresholdWrapper)
    assert loaded.threshold == 0.5


def test_load_model_artifact_rejects_malformed_metadata_schema(tmp_path: Path):
    _require_full_sklearn_and_skops()
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    from app.ml.artifacts import load_model_artifact, save_model_artifact

    model = Pipeline([("scaler", StandardScaler()), ("clf", LogisticRegression())])
    model.fit(np.array([[0.0], [1.0], [2.0], [3.0]]), np.array([0, 0, 1, 1]))
    _, meta_path, _ = save_model_artifact(model, tmp_path, {"model_version": "schema-test"})
    original = json.loads(meta_path.read_text(encoding="utf-8"))

    bad_types = {**original, "trusted_types": "not-a-list"}
    meta_path.write_text(json.dumps(bad_types), encoding="utf-8")
    with pytest.raises(ValueError, match="trusted_types"):
        load_model_artifact(tmp_path)

    bad_type_entry = {**original, "trusted_types": [""]}
    meta_path.write_text(json.dumps(bad_type_entry), encoding="utf-8")
    with pytest.raises(ValueError, match="trusted_types"):
        load_model_artifact(tmp_path)

    missing_hash = {k: v for k, v in original.items() if k != "artifact_sha256"}
    meta_path.write_text(json.dumps(missing_hash), encoding="utf-8")
    with pytest.raises(ValueError, match="artifact_sha256"):
        load_model_artifact(tmp_path)

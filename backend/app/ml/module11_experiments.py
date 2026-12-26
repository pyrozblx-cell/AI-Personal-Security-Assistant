r"""Module 11 reproducible ML reliability experiments on larger, independent, modern datasets.

Evaluates strictly offline on Ubuntu/Python 3.12 (never visits URLs, never executes HTML):
- URL experiments using ``phreshphish/phreshphish`` (CC BY 4.0, 2024–2025 temporal + domain-separated)
  plus OpenPhish Community Feed (eval-only live phishing recall) and ``realistic-eval-v1.0.0``.
- Message experiments using UCI SMS Spam Collection (CC BY 4.0, 2011) + Mendeley ``Dataset_5971``
  (CC BY 4.0, 2022, including real ``smishing`` class!) plus ``realistic-eval-v1.0.0``.
- Reports Wilson 95% CIs, validation-only threshold tuning, calibration Brier scores,
  unseen-domain / unseen-template metrics, and explicit acceptance criteria checks.

Usage (from backend/ directory):
    python -m app.ml.module11_experiments --output-dir ../ml-models/module11-report
"""

import argparse
import json
import math
from collections import defaultdict
from pathlib import Path

import numpy as np

from app.ml.approved_types import APPROVED_MODEL_TYPES
from app.ml.data_prep import (
    SMS_SPAM_LABEL_MAP,
    canonicalize_url,
    extract_message_group_key,
    extract_url_group_key,
    grouped_train_val_test_split,
    normalize_message_for_dedup,
    prepare_message_dataset,
)
from app.ml.eval_datasets import (
    EVAL_DATASET_VERSION,
    REALISTIC_MESSAGE_EVAL,
    REALISTIC_URL_EVAL,
    compute_eval_dataset_sha256,
)
from app.ml.evaluation import compute_binary_metrics
from app.ml.features import extract_url_feature_matrix, preprocess_message
from app.ml.features_v2 import (
    URL_FEATURE_NAMES_V2,
    URL_FEATURE_NAMES_V2_NO_HTTPS,
    extract_url_feature_matrix_v2,
)

PROJECT_ROOT = Path(__file__).resolve().parents[3]
RAW_DIR = PROJECT_ROOT / "datasets" / "raw"
RAW_M11_DIR = RAW_DIR / "m11"
PROVENANCE_DIR = PROJECT_ROOT / "datasets" / "provenance"
MODELS_DIR = PROJECT_ROOT / "ml-models"
RANDOM_SEED = 42


def wilson_ci(successes: int, total: int, z: float = 1.959963984540054) -> list[float]:
    """Return 95% Wilson score confidence interval ``[low, high]`` for a binomial proportion."""
    if total <= 0:
        return [0.0, 0.0]
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def metrics_with_ci(y_true: np.ndarray, y_pred: np.ndarray, y_score: np.ndarray) -> dict[str, object]:
    """Augment binary metrics with Brier score and Wilson 95% CIs on precision/recall/FPR/FNR."""
    base = compute_binary_metrics(y_true, y_pred, y_score)
    cm = base["confusion_matrix"]
    tp, fp, fn, tn = cm["tp"], cm["fp"], cm["fn"], cm["tn"]
    clipped = np.clip(y_score, 0.0, 1.0)
    base["brier_score"] = round(float(np.mean((clipped - y_true) ** 2)), 6)
    base["precision_ci95"] = wilson_ci(tp, tp + fp)
    base["recall_ci95"] = wilson_ci(tp, tp + fn)
    base["fpr_ci95"] = wilson_ci(fp, fp + tn)
    base["fnr_ci95"] = wilson_ci(fn, fn + tp)
    return base


def tune_threshold_on_validation(
    y_val: np.ndarray,
    val_scores: np.ndarray,
    *,
    max_fpr: float = 0.05,
) -> dict[str, float]:
    """Select decision threshold STRICTLY on validation data maximizing F1 under ``FPR <= max_fpr``."""
    best_thr = 0.5
    best_f1 = -1.0
    best_fpr = 1.0
    best_recall = 0.0
    for thr in np.linspace(0.10, 0.95, 86):
        preds = (val_scores >= thr).astype(int)
        m = compute_binary_metrics(y_val, preds)
        fpr = float(m["false_positive_rate"])
        f1 = float(m["f1"])
        rec = float(m["recall"])
        if fpr <= max_fpr and (f1 > best_f1 or (f1 == best_f1 and rec > best_recall)):
            best_f1 = f1
            best_fpr = fpr
            best_recall = rec
            best_thr = float(round(thr, 3))
    # Fallback to unconstrained max-F1 if no threshold met max_fpr.
    if best_f1 < 0.0:
        for thr in np.linspace(0.10, 0.95, 86):
            preds = (val_scores >= thr).astype(int)
            m = compute_binary_metrics(y_val, preds)
            f1 = float(m["f1"])
            if f1 > best_f1:
                best_f1 = f1
                best_fpr = float(m["false_positive_rate"])
                best_recall = float(m["recall"])
                best_thr = float(round(thr, 3))
    return {
        "threshold": best_thr,
        "val_f1": round(best_f1, 6),
        "val_fpr": round(best_fpr, 6),
        "val_recall": round(best_recall, 6),
    }


def _category_breakdown(categories: list[str], y_true: np.ndarray, y_pred: np.ndarray, y_score: np.ndarray) -> dict[str, dict[str, object]]:
    grouped: dict[str, list[int]] = defaultdict(list)
    for idx, cat in enumerate(categories):
        grouped[cat].append(idx)
    out: dict[str, dict[str, object]] = {}
    for cat, idxs in sorted(grouped.items()):
        sy, sp, ss = y_true[idxs], y_pred[idxs], y_score[idxs]
        errs = int(np.sum(sy != sp))
        out[cat] = {
            "count": len(idxs),
            "true_label": int(sy[0]),
            "errors": errs,
            "error_rate": round(errs / len(idxs), 4),
            "mean_score": round(float(np.mean(ss)), 4),
        }
    return out


def _load_phreshphish_split() -> tuple[object, object, object, dict[str, object]]:
    """Read ONLY metadata columns (never HTML) and build a temporal + domain-separated split."""
    import pandas as pd

    cols = ["url", "label", "date", "target"]
    tr_raw = pd.read_parquet(RAW_M11_DIR / "phreshphish_train_000.parquet", columns=cols)
    te_raw = pd.read_parquet(RAW_M11_DIR / "phreshphish_test_000.parquet", columns=cols)

    def _clean(df: pd.DataFrame) -> pd.DataFrame:
        out = df.dropna(subset=["url", "label"]).copy()
        out["url"] = out["url"].astype(str).str.strip()
        out["label"] = out["label"].astype(str).str.strip().str.lower().map({"benign": 0, "phish": 1})
        out = out.dropna(subset=["label"])
        out["label"] = out["label"].astype(int)
        out["date"] = out["date"].astype(str).str.slice(0, 10)
        out["canon"] = out["url"].map(canonicalize_url)
        out = out.drop_duplicates(subset=["canon"]).reset_index(drop=True)
        out["group"] = out["url"].map(extract_url_group_key)
        return out

    tr_all = _clean(tr_raw)
    te_all = _clean(te_raw)

    # Split train-000 chronologically by date into train (~80%) and val (~20%), then remove domain overlaps.
    dates_sorted = sorted(tr_all["date"].unique())
    cutoff_date = dates_sorted[max(1, int(len(dates_sorted) * 0.80))]
    train_df = tr_all[tr_all["date"] < cutoff_date].reset_index(drop=True)
    val_df = tr_all[tr_all["date"] >= cutoff_date].reset_index(drop=True)

    train_domains = set(train_df["group"])
    val_df = val_df[~val_df["group"].isin(train_domains)].reset_index(drop=True)
    seen_domains = train_domains | set(val_df["group"])
    # Test shard filtered strictly to unseen registrable domains!
    test_df = te_all[~te_all["group"].isin(seen_domains)].reset_index(drop=True)

    info = {
        "train_rows_raw": len(tr_raw),
        "test_rows_raw": len(te_raw),
        "train_clean_rows": len(train_df),
        "val_temporal_unseen_domain_rows": len(val_df),
        "test_unseen_domain_rows": len(test_df),
        "temporal_cutoff_date": cutoff_date,
        "train_date_range": [str(train_df["date"].min()), str(train_df["date"].max())],
        "val_date_range": [str(val_df["date"].min()), str(val_df["date"].max())] if len(val_df) else [],
        "test_date_range": [str(test_df["date"].min()), str(test_df["date"].max())] if len(test_df) else [],
        "train_class_dist": {"legit_0": int((train_df["label"] == 0).sum()), "phish_1": int((train_df["label"] == 1).sum())},
        "val_class_dist": {"legit_0": int((val_df["label"] == 0).sum()), "phish_1": int((val_df["label"] == 1).sum())},
        "test_class_dist": {"legit_0": int((test_df["label"] == 0).sum()), "phish_1": int((test_df["label"] == 1).sum())},
    }
    return train_df, val_df, test_df, info


def _run_url_experiments() -> dict[str, object]:
    from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    from app.ml.artifacts import load_model_artifact

    v1_model, _ = load_model_artifact(
        MODELS_DIR / "url-classification",
        approved_types=APPROVED_MODEL_TYPES["url-classification"],
    )

    train_df, val_df, test_df, split_info = _load_phreshphish_split()
    op_urls = [
        line.strip()
        for line in (RAW_M11_DIR / "openphish_feed.txt").read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip()
    ]
    eval_urls = [s.url for s in REALISTIC_URL_EVAL]
    eval_y = np.asarray([s.label for s in REALISTIC_URL_EVAL], dtype=int)
    eval_cats = [s.category for s in REALISTIC_URL_EVAL]
    wiki_probe_url = "https://www.wikipedia.org/wiki/Security_canary_e2e_101"

    X_tr_v2 = extract_url_feature_matrix_v2(train_df["url"].tolist(), URL_FEATURE_NAMES_V2)
    X_va_v2 = extract_url_feature_matrix_v2(val_df["url"].tolist(), URL_FEATURE_NAMES_V2)
    X_te_v2 = extract_url_feature_matrix_v2(test_df["url"].tolist(), URL_FEATURE_NAMES_V2)
    X_op_v2 = extract_url_feature_matrix_v2(op_urls, URL_FEATURE_NAMES_V2)
    X_ev_v2 = extract_url_feature_matrix_v2(eval_urls, URL_FEATURE_NAMES_V2)
    X_wk_v2 = extract_url_feature_matrix_v2([wiki_probe_url], URL_FEATURE_NAMES_V2)

    no_https_idx = [i for i, n in enumerate(URL_FEATURE_NAMES_V2) if n != "is_https"]
    y_tr = train_df["label"].to_numpy()
    y_va = val_df["label"].to_numpy()
    y_te = test_df["label"].to_numpy()

    # Baseline: existing url-v1.0.0 (PhiUSIIL, 22 v1 features)
    X_te_v1 = extract_url_feature_matrix(test_df["url"].tolist())
    X_op_v1 = extract_url_feature_matrix(op_urls)
    X_ev_v1 = extract_url_feature_matrix(eval_urls)
    X_wk_v1 = extract_url_feature_matrix([wiki_probe_url])

    v1_te_sc = v1_model.predict_proba(X_te_v1)[:, 1]
    v1_op_sc = v1_model.predict_proba(X_op_v1)[:, 1]
    v1_ev_sc = v1_model.predict_proba(X_ev_v1)[:, 1]
    v1_wk_sc = float(v1_model.predict_proba(X_wk_v1)[0, 1])

    results: dict[str, object] = {
        "existing_url_v1_phiusiil": {
            "threshold": 0.5,
            "phreshphish_test_unseen": metrics_with_ci(y_te, (v1_te_sc >= 0.5).astype(int), v1_te_sc),
            "openphish_recall": round(float(np.mean(v1_op_sc >= 0.5)), 4),
            "openphish_recall_ci95": wilson_ci(int(np.sum(v1_op_sc >= 0.5)), len(v1_op_sc)),
            "realistic_eval": metrics_with_ci(eval_y, (v1_ev_sc >= 0.5).astype(int), v1_ev_sc),
            "realistic_by_category": _category_breakdown(eval_cats, eval_y, (v1_ev_sc >= 0.5).astype(int), v1_ev_sc),
            "wikipedia_deep_path_score": round(v1_wk_sc, 6),
        }
    }

    candidates = [
        (
            "phresh_hgb_v2_all31",
            HistGradientBoostingClassifier(max_iter=200, learning_rate=0.06, max_depth=8, random_state=RANDOM_SEED),
            None,
        ),
        (
            "phresh_hgb_v2_no_https",
            HistGradientBoostingClassifier(max_iter=200, learning_rate=0.06, max_depth=8, random_state=RANDOM_SEED),
            no_https_idx,
        ),
        (
            "phresh_logreg_v2_balanced",
            Pipeline(
                [
                    ("scaler", StandardScaler()),
                    ("clf", LogisticRegression(C=0.5, max_iter=1000, class_weight="balanced", random_state=RANDOM_SEED)),
                ]
            ),
            None,
        ),
        (
            "phresh_rf_v2_balanced",
            RandomForestClassifier(
                n_estimators=200,
                max_depth=16,
                min_samples_leaf=3,
                class_weight="balanced_subsample",
                random_state=RANDOM_SEED,
                n_jobs=-1,
            ),
            None,
        ),
    ]

    for name, model, cols in candidates:
        Xtr = X_tr_v2 if cols is None else X_tr_v2[:, cols]
        Xva = X_va_v2 if cols is None else X_va_v2[:, cols]
        Xte = X_te_v2 if cols is None else X_te_v2[:, cols]
        Xop = X_op_v2 if cols is None else X_op_v2[:, cols]
        Xev = X_ev_v2 if cols is None else X_ev_v2[:, cols]
        Xwk = X_wk_v2 if cols is None else X_wk_v2[:, cols]

        model.fit(Xtr, y_tr)
        va_sc = model.predict_proba(Xva)[:, 1]
        tuned = tune_threshold_on_validation(y_va, va_sc, max_fpr=0.05)
        thr = tuned["threshold"]

        te_sc = model.predict_proba(Xte)[:, 1]
        op_sc = model.predict_proba(Xop)[:, 1]
        ev_sc = model.predict_proba(Xev)[:, 1]
        wk_sc = float(model.predict_proba(Xwk)[0, 1])

        te_pred = (te_sc >= thr).astype(int)
        ev_pred = (ev_sc >= thr).astype(int)

        results[name] = {
            "threshold_tuned_on_val": tuned,
            "threshold": thr,
            "phreshphish_test_unseen": metrics_with_ci(y_te, te_pred, te_sc),
            "openphish_recall": round(float(np.mean(op_sc >= thr)), 4),
            "openphish_recall_ci95": wilson_ci(int(np.sum(op_sc >= thr)), len(op_sc)),
            "realistic_eval": metrics_with_ci(eval_y, ev_pred, ev_sc),
            "realistic_by_category": _category_breakdown(eval_cats, eval_y, ev_pred, ev_sc),
            "wikipedia_deep_path_score": round(wk_sc, 6),
            "feature_count": len(URL_FEATURE_NAMES_V2_NO_HTTPS) if cols is not None else len(URL_FEATURE_NAMES_V2),
        }

    # Evaluate explicit acceptance criteria against baseline v1.
    v1_fpr = float(results["existing_url_v1_phiusiil"]["realistic_eval"]["false_positive_rate"])
    criteria_checks: dict[str, dict[str, bool]] = {}
    for name, r in results.items():
        if name == "existing_url_v1_phiusiil":
            continue
        criteria_checks[name] = {
            "realistic_fpr_drop_ge_30pp": float(r["realistic_eval"]["false_positive_rate"]) <= (v1_fpr - 0.30),
            "openphish_recall_ge_0_70": float(r["openphish_recall"]) >= 0.70,
            "phresh_test_pr_auc_ge_0_85": float(r["phreshphish_test_unseen"]["pr_auc"] or 0.0) >= 0.85,
            "phresh_test_f1_ge_0_75": float(r["phreshphish_test_unseen"]["f1"]) >= 0.75,
        }

    return {
        "split_info": split_info,
        "openphish_count": len(op_urls),
        "candidates": results,
        "acceptance_criteria": criteria_checks,
    }


def _build_char_word_union():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.pipeline import FeatureUnion

    return FeatureUnion(
        [
            ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=20_000, sublinear_tf=True)),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, max_features=30_000, sublinear_tf=True)),
        ]
    )


def _run_message_experiments() -> dict[str, object]:
    import pandas as pd
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.svm import LinearSVC

    from app.ml.artifacts import load_model_artifact

    v1_model, _ = load_model_artifact(
        MODELS_DIR / "scam-detection",
        approved_types=APPROVED_MODEL_TYPES["scam-detection"],
    )

    # Load UCI SMS Spam Collection (2011)
    uci_raw = pd.read_csv(
        RAW_DIR / "sms_spam" / "SMSSpamCollection",
        sep="\t",
        header=None,
        names=["label", "message"],
        encoding="utf-8",
        on_bad_lines="skip",
    )
    uci_clean, _ = prepare_message_dataset(uci_raw, label_map=SMS_SPAM_LABEL_MAP, dataset_name="sms_spam")
    uci_norm = set(uci_clean["message"].map(normalize_message_for_dedup))

    # Load Mendeley Dataset_5971 (2022, ham/spam/smishing)
    m_df = pd.read_csv(RAW_M11_DIR / "mendeley_sms" / "Dataset_5971.csv", encoding="utf-8", encoding_errors="replace")
    m_df = m_df.rename(columns={"LABEL": "raw_label", "TEXT": "message"})
    m_df["raw_label"] = m_df["raw_label"].astype(str).str.strip().str.lower()
    m_df["message"] = m_df["message"].astype(str).str.strip()
    m_df = m_df[m_df["raw_label"].isin({"ham", "spam", "smishing"}) & (m_df["message"].str.len() >= 2)].copy()
    m_df["label"] = m_df["raw_label"].map({"ham": 0, "spam": 1, "smishing": 1}).astype(int)
    m_df["norm"] = m_df["message"].map(normalize_message_for_dedup)
    m_df = m_df.drop_duplicates(subset=["norm"]).reset_index(drop=True)
    m_df["in_uci"] = m_df["norm"].isin(uci_norm)
    m_df["group"] = m_df["message"].map(extract_message_group_key)

    overlap_with_uci = int(m_df["in_uci"].sum())
    smishing_total = int((m_df["raw_label"] == "smishing").sum())

    # Combine deduplicated rows across UCI + Mendeley, keeping `raw_label` for smishing-only recall!
    uci_comb = uci_clean[["message", "label", "group"]].copy()
    uci_comb["raw_label"] = uci_comb["label"].map({0: "ham", 1: "spam"})
    uci_comb["source"] = "uci_2011"
    m_new = m_df[~m_df["in_uci"]][["message", "label", "group", "raw_label"]].copy()
    m_new["source"] = "mendeley_2022_new"

    combined = pd.concat([uci_comb, m_new], ignore_index=True)
    # Exclude exact duplicates of realistic-eval-v1.0.0 so realistic eval stays 100% unseen.
    eval_norms = {normalize_message_for_dedup(s.text) for s in REALISTIC_MESSAGE_EVAL}
    combined = combined[~combined["message"].map(normalize_message_for_dedup).isin(eval_norms)].reset_index(drop=True)

    train_df, val_df, test_df = grouped_train_val_test_split(combined, seed=RANDOM_SEED)

    X_tr = [preprocess_message(t) for t in train_df["message"].tolist()]
    X_va = [preprocess_message(t) for t in val_df["message"].tolist()]
    X_te = [preprocess_message(t) for t in test_df["message"].tolist()]
    y_tr = train_df["label"].to_numpy()
    y_va = val_df["label"].to_numpy()
    y_te = test_df["label"].to_numpy()
    te_smish_mask = (test_df["raw_label"] == "smishing").to_numpy()

    eval_msgs = [preprocess_message(s.text) for s in REALISTIC_MESSAGE_EVAL]
    eval_y = np.asarray([s.label for s in REALISTIC_MESSAGE_EVAL], dtype=int)
    eval_cats = [s.category for s in REALISTIC_MESSAGE_EVAL]

    def _score_model(name: str, model: object, thr: float) -> dict[str, object]:
        te_sc = model.predict_proba(X_te)[:, 1]
        ev_sc = model.predict_proba(eval_msgs)[:, 1]
        te_pred = (te_sc >= thr).astype(int)
        ev_pred = (ev_sc >= thr).astype(int)
        smish_rec = float(np.mean(te_pred[te_smish_mask])) if np.any(te_smish_mask) else 0.0
        smish_ci = wilson_ci(int(np.sum(te_pred[te_smish_mask])), int(np.sum(te_smish_mask)))
        return {
            "threshold": thr,
            "combined_test_unseen_templates": metrics_with_ci(y_te, te_pred, te_sc),
            "held_out_smishing_count": int(np.sum(te_smish_mask)),
            "held_out_smishing_recall": round(smish_rec, 4),
            "held_out_smishing_recall_ci95": smish_ci,
            "realistic_eval": metrics_with_ci(eval_y, ev_pred, ev_sc),
            "realistic_by_category": _category_breakdown(eval_cats, eval_y, ev_pred, ev_sc),
        }

    results: dict[str, object] = {
        "existing_msg_v1_uci_only": _score_model("existing_msg_v1_uci_only", v1_model, 0.5),
    }

    candidates = [
        (
            "combined_word_linear_svc",
            Pipeline(
                [
                    ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=20_000, sublinear_tf=True)),
                    ("clf", CalibratedClassifierCV(LinearSVC(class_weight="balanced", C=0.5, random_state=RANDOM_SEED), cv=3)),
                ]
            ),
        ),
        (
            "combined_char_word_linear_svc",
            Pipeline(
                [
                    ("features", _build_char_word_union()),
                    ("clf", CalibratedClassifierCV(LinearSVC(class_weight="balanced", C=0.5, random_state=RANDOM_SEED), cv=3)),
                ]
            ),
        ),
        (
            "combined_char_word_logreg",
            Pipeline(
                [
                    ("features", _build_char_word_union()),
                    ("clf", LogisticRegression(C=2.0, max_iter=1000, class_weight="balanced", random_state=RANDOM_SEED)),
                ]
            ),
        ),
    ]

    for name, pipe in candidates:
        pipe.fit(X_tr, y_tr)
        va_sc = pipe.predict_proba(X_va)[:, 1]
        tuned = tune_threshold_on_validation(y_va, va_sc, max_fpr=0.05)
        entry = _score_model(name, pipe, tuned["threshold"])
        entry["threshold_tuned_on_val"] = tuned
        results[name] = entry

    v1_f1 = float(results["existing_msg_v1_uci_only"]["realistic_eval"]["f1"])
    criteria: dict[str, dict[str, bool]] = {}
    for name, r in results.items():
        if name == "existing_msg_v1_uci_only":
            continue
        criteria[name] = {
            "realistic_f1_gain_ge_0_10": float(r["realistic_eval"]["f1"]) >= (v1_f1 + 0.10),
            "held_out_smishing_recall_ge_0_75": float(r["held_out_smishing_recall"]) >= 0.75,
        }

    return {
        "mendeley_dedup_rows": len(m_df),
        "mendeley_overlap_with_uci": overlap_with_uci,
        "mendeley_new_unique_rows": len(m_new),
        "mendeley_smishing_total": smishing_total,
        "combined_splits": {"train": len(train_df), "val": len(val_df), "test": len(test_df)},
        "candidates": results,
        "acceptance_criteria": criteria,
    }


def run_all(output_dir: Path) -> dict[str, object]:
    output_dir.mkdir(parents=True, exist_ok=True)
    eval_prov = json.loads((PROVENANCE_DIR / "realistic_eval_v1.json").read_text(encoding="utf-8"))
    actual_eval_sha = compute_eval_dataset_sha256()
    if eval_prov.get("dataset_sha256") != actual_eval_sha:
        raise AssertionError("realistic_eval_v1.json SHA-256 mismatch!")

    url_res = _run_url_experiments()
    msg_res = _run_message_experiments()

    report = {
        "eval_dataset_version": EVAL_DATASET_VERSION,
        "eval_dataset_sha256": actual_eval_sha,
        "url_experiments": url_res,
        "message_experiments": msg_res,
    }
    (output_dir / "module11_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Human-readable Markdown summary
    lines = [
        "# Module 11 — Major ML Reliability Improvement Report",
        "",
        "## URL Models (Temporal + Unseen-Domain PhreshPhish, OpenPhish, Realistic Eval)",
        "| Model | Thr | Phresh Test F1 | PR-AUC | OpenPhish Rec | Realistic FPR | Realistic F1 | Wiki Deep Path |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, r in url_res["candidates"].items():
        pt = r["phreshphish_test_unseen"]
        re_m = r["realistic_eval"]
        lines.append(
            f"| `{name}` | {r['threshold']:.3f} | {pt['f1']:.4f} | {pt['pr_auc']:.4f} | "
            f"{r['openphish_recall']:.4f} | {re_m['false_positive_rate']:.4f} | {re_m['f1']:.4f} | "
            f"{r['wikipedia_deep_path_score']:.4f} |"
        )
    lines.extend(
        [
            "",
            "## Message Models (Template-Grouped UCI + Mendeley 2022 + Realistic Eval)",
            "| Model | Thr | Combined Test F1 | Smishing Recall | Realistic FPR | Realistic F1 | Transactional Err |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for name, r in msg_res["candidates"].items():
        ct = r["combined_test_unseen_templates"]
        re_m = r["realistic_eval"]
        tr_err = r["realistic_by_category"]["legit_transactional"]["error_rate"]
        lines.append(
            f"| `{name}` | {r['threshold']:.3f} | {ct['f1']:.4f} | {r['held_out_smishing_recall']:.4f} | "
            f"{re_m['false_positive_rate']:.4f} | {re_m['f1']:.4f} | {tr_err:.4f} |"
        )
    (output_dir / "module11_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("MODULE11_EXPERIMENTS_OK")
    print("\n".join(lines))
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Module 11 ML reliability experiments.")
    parser.add_argument("--output-dir", type=Path, default=MODELS_DIR / "module11-report")
    args = parser.parse_args()
    run_all(args.output_dir)


if __name__ == "__main__":
    main()

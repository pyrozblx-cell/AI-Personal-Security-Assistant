r"""Module 6 reliability investigation and realistic evaluation runner.

Runs strictly offline on Ubuntu/Python 3.12 (no network access, never visits URLs).
Produces concrete evidence for:
1. Why legitimate deep-path URLs (e.g. Wikipedia) received high scores under PhiUSIIL url-v1.0.0.
2. Class-conditional shortcut distributions in the PhiUSIIL training split.
3. Controlled counterfactual probes and validation-split permutation importance.
4. Side-by-side comparison of:
   - Existing `url-v1.0.0` (22 features, HistGradientBoosting)
   - Shortcut-ablated HistGradientBoosting (domain/security features only)
   - Regularized LogisticRegression (domain/security features only)
   - Existing hybrid engine (heuristic + url-v1.0.0 with approved standalone cap)
5. Message model evaluation on unseen realistic categories + fold-averaged LinearSVC term weights.

Usage (from backend/ directory):
    python -m app.ml.evaluate_reliability --output-dir ../ml-models/reliability-report
"""

import argparse
import json
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.ml.approved_types import APPROVED_MODEL_TYPES
from app.ml.artifacts import load_model_artifact
from app.ml.data_prep import (
    PHIUSIIL_LABEL_MAP,
    SMS_SPAM_LABEL_MAP,
    extract_url_group_key,
    grouped_train_val_test_split,
    normalize_message_for_dedup,
    prepare_message_dataset,
    prepare_url_dataset,
)
from app.ml.eval_datasets import (
    EVAL_DATASET_VERSION,
    REALISTIC_MESSAGE_EVAL,
    REALISTIC_URL_EVAL,
    compute_eval_dataset_sha256,
)
from app.ml.evaluation import compute_binary_metrics
from app.ml.features import URL_FEATURE_NAMES, extract_url_feature_matrix, preprocess_message
from app.services.hybrid_scorer import ModelOutcome, fuse_url_analysis
from app.services.url_analyzer import analyze_url

PROJECT_ROOT = Path(__file__).resolve().parents[3]
RAW_DIR = PROJECT_ROOT / "datasets" / "raw"
PROVENANCE_DIR = PROJECT_ROOT / "datasets" / "provenance"
MODELS_DIR = PROJECT_ROOT / "ml-models"
RANDOM_SEED = 42

# Features suspected of acting as PhiUSIIL homepage-vs-phishing-path shortcuts.
SHORTCUT_PATH_FEATURES: frozenset[str] = frozenset(
    {
        "url_length",
        "path_length",
        "query_length",
        "num_slashes",
        "num_digits",
        "digit_ratio",
        "num_special_chars",
        "is_https",
    }
)

DOMAIN_SECURITY_INDICES: list[int] = [
    i for i, name in enumerate(URL_FEATURE_NAMES) if name not in SHORTCUT_PATH_FEATURES
]
DOMAIN_SECURITY_FEATURES: list[str] = [URL_FEATURE_NAMES[i] for i in DOMAIN_SECURITY_INDICES]

COUNTERFACTUAL_WIKI_PROBES: tuple[tuple[str, str], ...] = (
    ("bare_homepage_https", "https://www.wikipedia.org"),
    ("trailing_slash_https", "https://www.wikipedia.org/"),
    ("plain_deep_path_https", "https://www.wikipedia.org/wiki/Security"),
    ("underscores_path_https", "https://www.wikipedia.org/wiki/Security_canary_guide"),
    ("target_fp_with_digits_underscores", "https://www.wikipedia.org/wiki/Security_canary_e2e_101"),
    ("query_params_https", "https://www.wikipedia.org/w/index.php?title=Security&action=view"),
    ("bare_homepage_http", "http://www.wikipedia.org"),
    ("suspicious_brand_example", "https://evilpaypal.com/login?verify=1"),
)


def _category_metrics(
    categories: list[str],
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_score: np.ndarray,
) -> dict[str, dict[str, object]]:
    grouped: dict[str, list[int]] = defaultdict(list)
    for idx, cat in enumerate(categories):
        grouped[cat].append(idx)

    result: dict[str, dict[str, object]] = {}
    for cat, indices in sorted(grouped.items()):
        sub_y = y_true[indices]
        sub_p = y_pred[indices]
        sub_s = y_score[indices]
        expected_lbl = int(sub_y[0])
        errors = int(np.sum(sub_p != sub_y))
        result[cat] = {
            "count": len(indices),
            "true_label": expected_lbl,
            "errors": errors,
            "error_rate": round(errors / len(indices), 4),
            "mean_score": round(float(np.mean(sub_s)), 4),
            "min_score": round(float(np.min(sub_s)), 4),
            "max_score": round(float(np.max(sub_s)), 4),
        }
    return result


def _shortcut_distributions(X_train: np.ndarray, y_train: np.ndarray) -> dict[str, dict[str, float]]:
    """Compute class-conditional summary stats exposing PhiUSIIL dataset shortcuts."""
    legit = X_train[y_train == 0]
    phish = X_train[y_train == 1]

    def _stats(arr: np.ndarray, idx: int) -> dict[str, float]:
        col = arr[:, idx]
        return {
            "mean": round(float(np.mean(col)), 4),
            "median": round(float(np.median(col)), 4),
            "pct_gt_zero": round(float(np.mean(col > 0) * 100.0), 2),
        }

    tracked = (
        "url_length",
        "path_length",
        "query_length",
        "num_slashes",
        "num_digits",
        "digit_ratio",
        "num_special_chars",
        "is_https",
        "hostname_length",
        "hostname_entropy",
    )
    out: dict[str, dict[str, float]] = {}
    for name in tracked:
        idx = URL_FEATURE_NAMES.index(name)
        ls = _stats(legit, idx)
        ps = _stats(phish, idx)
        out[name] = {
            "legit_mean": ls["mean"],
            "legit_median": ls["median"],
            "legit_pct_gt_zero": ls["pct_gt_zero"],
            "phish_mean": ps["mean"],
            "phish_median": ps["median"],
            "phish_pct_gt_zero": ps["pct_gt_zero"],
        }
    return out


def _message_top_terms_calibrated(model: object, top_k: int = 20) -> dict[str, list[dict[str, object]]] | None:
    """Extract average LinearSVC coefficients across CalibratedClassifierCV folds."""
    vec = model.named_steps.get("tfidf")
    clf = model.named_steps.get("clf")
    if vec is None or clf is None or not hasattr(clf, "calibrated_classifiers_"):
        return None
    coefs = []
    for cc in clf.calibrated_classifiers_:
        est = getattr(cc, "estimator", None)
        if est is not None and hasattr(est, "coef_"):
            coefs.append(est.coef_[0])
    if not coefs:
        return None
    mean_coef = np.mean(np.vstack(coefs), axis=0)
    names = vec.get_feature_names_out()
    pos_idx = np.argsort(mean_coef)[-top_k:][::-1]
    neg_idx = np.argsort(mean_coef)[:top_k]
    return {
        "top_malicious_terms": [
            {"term": str(names[i]), "weight": round(float(mean_coef[i]), 4)} for i in pos_idx
        ],
        "top_legitimate_terms": [
            {"term": str(names[i]), "weight": round(float(mean_coef[i]), 4)} for i in neg_idx
        ],
    }


def _verify_eval_provenance() -> str:
    prov_path = PROVENANCE_DIR / "realistic_eval_v1.json"
    if not prov_path.is_file():
        raise FileNotFoundError(f"Missing evaluation provenance file: {prov_path}")
    prov = json.loads(prov_path.read_text(encoding="utf-8"))
    actual_sha = compute_eval_dataset_sha256()
    if prov.get("dataset_sha256") != actual_sha:
        raise AssertionError(
            f"Evaluation dataset SHA-256 mismatch: provenance={prov.get('dataset_sha256')}, actual={actual_sha}"
        )
    if prov.get("version") != EVAL_DATASET_VERSION:
        raise AssertionError(f"Evaluation dataset version mismatch: {prov.get('version')}")
    return actual_sha


def run_reliability_evaluation(output_dir: Path) -> dict[str, object]:
    output_dir.mkdir(parents=True, exist_ok=True)
    eval_sha = _verify_eval_provenance()

    # Load existing trained artifacts safely (strictly reusing approved allowlists).
    url_model, url_meta = load_model_artifact(
        MODELS_DIR / "url-classification",
        approved_types=APPROVED_MODEL_TYPES["url-classification"],
    )
    msg_model, msg_meta = load_model_artifact(
        MODELS_DIR / "scam-detection",
        approved_types=APPROVED_MODEL_TYPES["scam-detection"],
    )

    # Load training/val/test splits for diagnostics & identical-split alternative training.
    url_raw = pd.read_csv(RAW_DIR / "phiusiil" / "PhiUSIIL_Phishing_URL_Dataset.csv", usecols=["URL", "label"])
    url_clean, _ = prepare_url_dataset(url_raw, label_map=PHIUSIIL_LABEL_MAP, dataset_name="phiusiil_urls")
    u_train, u_val, u_test = grouped_train_val_test_split(url_clean, seed=RANDOM_SEED)

    X_u_train = extract_url_feature_matrix(u_train["url"].tolist())
    y_u_train = u_train["label"].to_numpy()
    X_u_val = extract_url_feature_matrix(u_val["url"].tolist())
    y_u_val = u_val["label"].to_numpy()
    X_u_test = extract_url_feature_matrix(u_test["url"].tolist())
    y_u_test = u_test["label"].to_numpy()

    # Domain leakage check: realistic eval vs PhiUSIIL training domains.
    train_domains = set(u_train["group"])
    eval_urls = [s.url for s in REALISTIC_URL_EVAL]
    eval_url_y = np.asarray([s.label for s in REALISTIC_URL_EVAL], dtype=int)
    eval_url_cats = [s.category for s in REALISTIC_URL_EVAL]
    eval_domains = {extract_url_group_key(u) for u in eval_urls}
    overlapping_eval_domains = sorted(train_domains & eval_domains)

    # 1. Shortcut distributions on PhiUSIIL training split.
    shortcut_stats = _shortcut_distributions(X_u_train, y_u_train)

    # 2. Controlled counterfactual probes on Wikipedia URL.
    probe_urls = [u for _, u in COUNTERFACTUAL_WIKI_PROBES]
    probe_X = extract_url_feature_matrix(probe_urls)
    probe_scores = url_model.predict_proba(probe_X)[:, 1]
    counterfactuals = [
        {"probe": label, "url": u, "raw_score": round(float(sc), 6)}
        for (label, u), sc in zip(COUNTERFACTUAL_WIKI_PROBES, probe_scores, strict=True)
    ]

    # 3. Permutation importance on a fixed validation subset (importance != causation).
    rng = np.random.default_rng(RANDOM_SEED)
    perm_idx = rng.choice(len(X_u_val), size=min(10_000, len(X_u_val)), replace=False)
    perm = permutation_importance(
        url_model,
        X_u_val[perm_idx],
        y_u_val[perm_idx],
        scoring="roc_auc",
        n_repeats=3,
        random_state=RANDOM_SEED,
        n_jobs=-1,
    )
    perm_ranking = sorted(
        [
            {
                "feature": URL_FEATURE_NAMES[i],
                "mean_importance": round(float(perm.importances_mean[i]), 6),
                "std": round(float(perm.importances_std[i]), 6),
            }
            for i in range(len(URL_FEATURE_NAMES))
        ],
        key=lambda row: row["mean_importance"],
        reverse=True,
    )

    # 4. Train shortcut-ablated HGB & domain-focused LogisticRegression on the EXACT same train split.
    abl_hgb = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.08, max_depth=8, random_state=RANDOM_SEED)
    abl_hgb.fit(X_u_train[:, DOMAIN_SECURITY_INDICES], y_u_train)

    abl_logreg = Pipeline(
        [
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(C=0.5, max_iter=1000, class_weight="balanced", random_state=RANDOM_SEED)),
        ]
    )
    abl_logreg.fit(X_u_train[:, DOMAIN_SECURITY_INDICES], y_u_train)

    # Evaluate all models on BOTH PhiUSIIL held-out test set and realistic independent eval set.
    X_eval = extract_url_feature_matrix(eval_urls)

    def _eval_pair(name: str, model: object, cols: list[int] | None) -> dict[str, object]:
        Xt = X_u_test if cols is None else X_u_test[:, cols]
        Xe = X_eval if cols is None else X_eval[:, cols]
        t_scores = model.predict_proba(Xt)[:, 1]
        t_preds = (t_scores >= 0.5).astype(int)
        e_scores = model.predict_proba(Xe)[:, 1]
        e_preds = (e_scores >= 0.5).astype(int)
        return {
            "name": name,
            "phiusiil_test": compute_binary_metrics(y_u_test, t_preds, t_scores),
            "realistic_eval": compute_binary_metrics(eval_url_y, e_preds, e_scores),
            "realistic_by_category": _category_metrics(eval_url_cats, eval_url_y, e_preds, e_scores),
        }

    url_comparisons = {
        "existing_url_v1_hgb_22feat": _eval_pair("url-v1.0.0 HGB (22 features)", url_model, None),
        "ablated_hgb_domain_only": _eval_pair(
            f"HGB ({len(DOMAIN_SECURITY_FEATURES)} domain/security features)", abl_hgb, DOMAIN_SECURITY_INDICES
        ),
        "ablated_logreg_domain_only": _eval_pair(
            f"LogReg ({len(DOMAIN_SECURITY_FEATURES)} domain/security features)", abl_logreg, DOMAIN_SECURITY_INDICES
        ),
    }

    # Evaluate hybrid system (heuristic + existing url-v1.0.0) on realistic eval set (threshold >= 50 = high).
    existing_eval_scores = url_model.predict_proba(X_eval)[:, 1]
    hybrid_scores = []
    hybrid_preds_high = []
    for u, sc in zip(eval_urls, existing_eval_scores, strict=True):
        res = fuse_url_analysis(
            analyze_url(u),
            enable_ml=True,
            url_outcome=ModelOutcome(status="evaluated", model_version=url_meta["model_version"], raw_score=float(sc)),
            url_model_available=True,
        )
        hybrid_scores.append(res.score / 100.0)
        hybrid_preds_high.append(1 if res.risk_level == "high" else 0)
    hybrid_y_score = np.asarray(hybrid_scores, dtype=float)
    hybrid_y_pred = np.asarray(hybrid_preds_high, dtype=int)
    hybrid_eval = {
        "realistic_eval_at_high_threshold": compute_binary_metrics(eval_url_y, hybrid_y_pred, hybrid_y_score),
        "realistic_by_category": _category_metrics(eval_url_cats, eval_url_y, hybrid_y_pred, hybrid_y_score),
    }

    # 5. Message model evaluation on independent realistic message set.
    sms_raw = pd.read_csv(
        RAW_DIR / "sms_spam" / "SMSSpamCollection",
        sep="\t",
        header=None,
        names=["label", "message"],
        encoding="utf-8",
        on_bad_lines="skip",
    )
    sms_clean, _ = prepare_message_dataset(sms_raw, label_map=SMS_SPAM_LABEL_MAP, dataset_name="sms_spam")
    m_train, _, _ = grouped_train_val_test_split(sms_clean, seed=RANDOM_SEED)
    train_norm_msgs = set(m_train["message"].map(normalize_message_for_dedup))
    eval_msgs_raw = [s.text for s in REALISTIC_MESSAGE_EVAL]
    eval_msg_y = np.asarray([s.label for s in REALISTIC_MESSAGE_EVAL], dtype=int)
    eval_msg_cats = [s.category for s in REALISTIC_MESSAGE_EVAL]
    msg_overlap = sum(1 for t in eval_msgs_raw if normalize_message_for_dedup(t) in train_norm_msgs)

    X_eval_msg = [preprocess_message(t) for t in eval_msgs_raw]
    msg_scores = msg_model.predict_proba(X_eval_msg)[:, 1]
    msg_preds = (msg_scores >= 0.5).astype(int)

    message_eval = {
        "model_version": msg_meta["model_version"],
        "exact_overlap_with_sms_train": msg_overlap,
        "realistic_eval": compute_binary_metrics(eval_msg_y, msg_preds, msg_scores),
        "realistic_by_category": _category_metrics(eval_msg_cats, eval_msg_y, msg_preds, msg_scores),
        "top_linear_terms": _message_top_terms_calibrated(msg_model, top_k=20),
    }

    report: dict[str, object] = {
        "eval_dataset_version": EVAL_DATASET_VERSION,
        "eval_dataset_sha256": eval_sha,
        "url_eval_count": len(REALISTIC_URL_EVAL),
        "message_eval_count": len(REALISTIC_MESSAGE_EVAL),
        "phiusiil_domain_overlap_count": len(overlapping_eval_domains),
        "phiusiil_overlapping_domains": overlapping_eval_domains,
        "domain_security_features": DOMAIN_SECURITY_FEATURES,
        "removed_shortcut_features": sorted(SHORTCUT_PATH_FEATURES),
        "shortcut_distributions_train": shortcut_stats,
        "wikipedia_counterfactual_probes": counterfactuals,
        "permutation_importance_val_roc_auc": perm_ranking,
        "url_model_comparisons": url_comparisons,
        "hybrid_url_v1_eval": hybrid_eval,
        "message_model_eval": message_eval,
    }

    (output_dir / "reliability_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Write concise human-readable Markdown report.
    lines = [
        "# Module 6 — Real-World Model Reliability Report",
        "",
        f"- Eval dataset: `{EVAL_DATASET_VERSION}` (`sha256={eval_sha}`)",
        f"- URL samples: `{len(REALISTIC_URL_EVAL)}` (PhiUSIIL train domain overlaps: `{len(overlapping_eval_domains)}`)",
        f"- Message samples: `{len(REALISTIC_MESSAGE_EVAL)}` (SMS train exact overlaps: `{msg_overlap}`)",
        "",
        "## Wikipedia Counterfactual Probes (`url-v1.0.0`)",
        "| Probe | URL | Raw Score |",
        "| :--- | :--- | ---: |",
    ]
    for row in counterfactuals:
        lines.append(f"| `{row['probe']}` | `{row['url']}` | {row['raw_score']:.6f} |")

    lines.extend(["", "## URL Model Comparison (Realistic Eval Set)", "| Model | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR | FNR |", "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"])
    for key, comp in url_comparisons.items():
        m = comp["realistic_eval"]
        lines.append(
            f"| `{key}` | {m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} | "
            f"{m['roc_auc']:.4f} | {m['pr_auc']:.4f} | {m['false_positive_rate']:.4f} | {m['false_negative_rate']:.4f} |"
        )
    hm = hybrid_eval["realistic_eval_at_high_threshold"]
    lines.append(
        f"| `hybrid_url_v1_high_risk` | {hm['precision']:.4f} | {hm['recall']:.4f} | {hm['f1']:.4f} | "
        f"{hm['roc_auc']:.4f} | {hm['pr_auc']:.4f} | {hm['false_positive_rate']:.4f} | {hm['false_negative_rate']:.4f} |"
    )

    mm = message_eval["realistic_eval"]
    lines.extend(
        [
            "",
            "## Message Model (`msg-v1.0.0`) on Realistic Eval Set",
            (
                f"- Precision: `{mm['precision']:.4f}`, Recall: `{mm['recall']:.4f}`, F1: `{mm['f1']:.4f}`, "
                f"ROC-AUC: `{mm['roc_auc']:.4f}`, PR-AUC: `{mm['pr_auc']:.4f}`, "
                f"FPR: `{mm['false_positive_rate']:.4f}`, FNR: `{mm['false_negative_rate']:.4f}`"
            ),
        ]
    )
    (output_dir / "reliability_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("RELIABILITY_EVAL_OK")
    print(json.dumps(report, indent=2))
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Module 6 shortcut investigation and realistic evaluation.")
    parser.add_argument("--output-dir", type=Path, default=MODELS_DIR / "reliability-report")
    args = parser.parse_args()
    run_reliability_evaluation(args.output_dir)


if __name__ == "__main__":
    main()

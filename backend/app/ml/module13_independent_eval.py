r"""Module 13 forensic audit & untouched independent SMS validation pipeline.

Performs:
1. PII-safe forensic audit of Module 12's ``hf_sample_10k.csv`` (reporting exact
   ``synthetic`` / ``auto_not_otp`` / ``success`` shares, regional skew, non-ASCII
   rate, sender concentration, and raw email-PII counts without printing raw PII).
2. Audit and deduplication of Zenodo ``10.5281/zenodo.25485809`` (CC BY 4.0),
   strictly excluding ``amo`` (UCI) and ``mis`` (Mendeley) from the independent
   evaluation set and verifying zero normalized/template leakage against training.
3. Controlled comparison on the SAME untouched independent benchmark:
   - ``existing_msg_v1_uci_only`` (loaded from trained ``ml-models/scam-detection``)
   - ``m12_char_word_linear_svc`` (Module 12 candidate, incl. synthetic HF rows)
   - ``m13_clean_no_synthetic_char_word_svc`` (HF restricted to ``success`` + ASCII only)
   - ``m13_no_hf_char_word_svc`` (source-confounding ablation: zero HF rows)
   - ``m13_no_hf_word_logreg`` (compact interpretable baseline, zero HF rows)
   - ``m13_clean_no_mask_char_word_svc`` (mask-token ablation without synthetic HF rows)
4. Pre-declared promotion-gate evaluation (PASS/FAIL) — never promotes silently.

All heavy ML imports (``numpy``, ``pandas``, ``sklearn``) are deferred inside
``run_independent_evaluation`` so lightweight unit tests run without compiled DLLs.

Usage (from backend/ directory):
    python -m app.ml.module13_independent_eval --output-dir ../ml-models/module13-report
"""

import argparse
import csv
import hashlib
import json
import math
import re
from collections import Counter, defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
RAW_DIR = PROJECT_ROOT / "datasets" / "raw"
RAW_M11_DIR = RAW_DIR / "m11"
RAW_M12_DIR = RAW_DIR / "m12"
RAW_M13_DIR = RAW_DIR / "m13"
PROVENANCE_DIR = PROJECT_ROOT / "datasets" / "provenance"
MODELS_DIR = PROJECT_ROOT / "ml-models"
RANDOM_SEED = 42

_HEX24_RE = re.compile(r"^[0-9a-f]{24}$", re.IGNORECASE)
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_DLT_HEADER_RE = re.compile(r"^[A-Z]{2}-[A-Z0-9]{4,8}(?:-[SPGT])?$", re.IGNORECASE)
_PHONE_LIKE_RE = re.compile(r"\d{7,}")
_INDIA_TERM_RE = re.compile(
    r"\b(inr|rs\.?|rupees?|upi|neft|imps|rtgs|hdfc|icici|sbi|axis|kotak|paytm|phonepe|gpay|"
    r"airtel|jio|vodafone|aadhaar|pan|kyc|irctc|swiggy|zomato|flipkart|myntra|bigbasket|"
    r"meesho|nykaa|ola|uber|rapido|practo|pvr|makemytrip|india|indian)\b",
    re.IGNORECASE,
)
_TXN_KW_RE = re.compile(
    r"\b(otp|debited|credited|a/c|acct|account|order|delivered|delivery|shipped|"
    r"pnr|flight|booking|appointment|txn|transaction|upi|imps|neft|inr|rs\.?|"
    r"balance|statement|invoice|receipt|payment|verification code|parcel|due on|"
    r"renew|renewal|fee|eur|usd|gbp|ngn|funds|bill|billing|checking|debit)\b",
    re.IGNORECASE,
)
_SCAM_LURE_RE = re.compile(
    r"\b(won a prize|lottery|claim your prize|wire transfer|seed phrase|gift card|"
    r"urgent.*verify|suspended.*click|congratulations.*won)\b",
    re.IGNORECASE,
)

# Pre-declared Module 13 promotion gates (must ALL pass to justify promoting msg-v2.0.0).
PROMOTION_GATES = {
    "min_independent_smishing_recall": 0.95,
    "min_mendeley_smishing_recall": 0.95,
    "min_independent_txn_fpr_drop_pp": 0.30,
    "max_realistic_modern_phishing_fnr": 0.25,
    "max_independent_brier_score": 0.15,
    "max_realistic_brier_score": 0.15,
    "require_zero_leakage": True,
}


def wilson_ci_pure(successes: int, total: int, z: float = 1.959963984540054) -> list[float]:
    """Return 95% Wilson score CI ``[low, high]`` without requiring NumPy."""
    if total <= 0:
        return [0.0, 0.0]
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def reconcile_row_counts(
    *,
    original_rows: int,
    excluded_by_reason: dict[str, int],
    retained_rows: int,
) -> dict[str, object]:
    """Reconcile pre-filter dataset rows against explicit exclusion reasons."""
    excluded_total = sum(int(v) for v in excluded_by_reason.values())
    expected_retained = int(original_rows) - excluded_total
    reconciled = expected_retained == int(retained_rows)
    return {
        "original_rows": int(original_rows),
        "excluded_by_reason": {k: int(v) for k, v in excluded_by_reason.items()},
        "excluded_total": excluded_total,
        "retained_rows": int(retained_rows),
        "reconciled": reconciled,
    }


def compute_leakage_counts(
    *,
    train_norms: set[str],
    train_groups: set[str],
    eval_norms: set[str],
    eval_groups: set[str],
) -> dict[str, object]:
    """Compute exact normalized-text and template-group overlap counts across splits."""
    norm_overlap = len(train_norms & eval_norms)
    group_overlap = len(train_groups & eval_groups)
    return {
        "norm_overlap_count": norm_overlap,
        "group_overlap_count": group_overlap,
        "zero_leakage": norm_overlap == 0 and group_overlap == 0,
    }


def compute_threshold_matched_metrics(
    y_true: list[int],
    y_score: list[float],
    *,
    target_fpr: float = 0.05,
    target_tpr: float = 0.95,
) -> dict[str, object]:
    """Compute empirical ``TPR @ target_fpr`` and ``FPR @ target_tpr`` operating points.

    Uses sorted unique decision thresholds so candidates can be compared at matched
    operating points without peeking at the evaluation set during training/tuning.
    """
    if len(y_true) != len(y_score) or not y_true:
        return {
            "target_fpr": target_fpr,
            "tpr_at_target_fpr": None,
            "actual_fpr_at_target_fpr": None,
            "threshold_at_target_fpr": None,
            "target_tpr": target_tpr,
            "fpr_at_target_tpr": None,
            "actual_tpr_at_target_tpr": None,
            "threshold_at_target_tpr": None,
        }

    total_pos = sum(1 for y in y_true if int(y) == 1)
    total_neg = len(y_true) - total_pos
    if total_pos == 0 or total_neg == 0:
        return {
            "target_fpr": target_fpr,
            "tpr_at_target_fpr": None,
            "actual_fpr_at_target_fpr": None,
            "threshold_at_target_fpr": None,
            "target_tpr": target_tpr,
            "fpr_at_target_tpr": None,
            "actual_tpr_at_target_tpr": None,
            "threshold_at_target_tpr": None,
        }

    pairs = sorted(zip(y_score, y_true, strict=True), key=lambda item: float(item[0]), reverse=True)
    # Candidate thresholds: above max (0 positives), each distinct score value.
    best_tpr = 0.0
    best_tpr_fpr = 0.0
    best_tpr_thr = float(pairs[0][0]) + 1e-9

    best_fpr = 1.0
    best_fpr_tpr = 1.0
    best_fpr_thr = float(pairs[-1][0])

    tp = 0
    fp = 0
    idx = 0
    n = len(pairs)
    while idx < n:
        thr = float(pairs[idx][0])
        while idx < n and float(pairs[idx][0]) == thr:
            if int(pairs[idx][1]) == 1:
                tp += 1
            else:
                fp += 1
            idx += 1
        tpr = tp / total_pos
        fpr = fp / total_neg
        if fpr <= target_fpr and (tpr > best_tpr or (tpr == best_tpr and fpr < best_tpr_fpr)):
            best_tpr = tpr
            best_tpr_fpr = fpr
            best_tpr_thr = thr
        if tpr >= target_tpr and (fpr < best_fpr or (fpr == best_fpr and tpr > best_fpr_tpr)):
            best_fpr = fpr
            best_fpr_tpr = tpr
            best_fpr_thr = thr

    return {
        "target_fpr": target_fpr,
        "tpr_at_target_fpr": round(best_tpr, 4),
        "actual_fpr_at_target_fpr": round(best_tpr_fpr, 4),
        "threshold_at_target_fpr": round(best_tpr_thr, 6),
        "target_tpr": target_tpr,
        "fpr_at_target_tpr": round(best_fpr, 4),
        "actual_tpr_at_target_tpr": round(best_fpr_tpr, 4),
        "threshold_at_target_tpr": round(best_fpr_thr, 6),
    }


def classify_zenodo_source(object_id: str) -> str:
    """Map Zenodo 25485809 ``objectID`` values to canonical dataset provenance groups."""
    cleaned = str(object_id or "").strip()
    if _HEX24_RE.match(cleaned):
        return "sms_gateway"
    lowered = cleaned.lower()
    if lowered in {"amo", "mis", "exais", "audr"}:
        return lowered
    return "unknown"


def is_ascii_only(text: str) -> bool:
    """Return True iff every character in ``text`` is 7-bit ASCII."""
    return all(ord(ch) < 128 for ch in text)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def audit_hf_sample10k_rows(rows: list[dict[str, str]]) -> dict[str, object]:
    """Compute a strictly PII-safe forensic audit over ``hf_sample_10k.csv`` rows."""
    phish_counts: Counter[str] = Counter()
    cls_status_benign: Counter[str] = Counter()
    sender_present: Counter[bool] = Counter()
    sender_counts: Counter[str] = Counter()
    otp_flag_benign: Counter[str] = Counter()
    otp_intent_benign: Counter[str] = Counter()

    benign_total = 0
    dlt_headers = 0
    short_no_sender = 0
    india_terms = 0
    non_ascii = 0
    pii_email_count = 0
    scam_lure_matches = 0

    for row in rows:
        is_phish = str(row.get("is_phishing_original", "")).strip().lower()
        phish_counts[is_phish] += 1
        if is_phish != "false":
            continue
        benign_total += 1
        msg = str(row.get("sms_text", "")).strip()
        cls_status_benign[str(row.get("classification_status", "")).strip() or "missing"] += 1

        snd = str(row.get("sender", "")).strip()
        has_snd = bool(snd and snd.lower() not in {"nan", "none", "unknown"})
        sender_present[has_snd] += 1
        if has_snd:
            sender_counts[snd] += 1
            if _DLT_HEADER_RE.match(snd):
                dlt_headers += 1
        elif len(msg) <= 40:
            short_no_sender += 1

        po = str(row.get("predicted_is_otp", "")).strip().lower()
        otp_flag_benign[po or "missing"] += 1
        if po == "true":
            intent = str(row.get("predicted_otp_intent", "")).strip() or "unspecified"
            otp_intent_benign[intent] += 1

        if _INDIA_TERM_RE.search(msg):
            india_terms += 1
        if not is_ascii_only(msg):
            non_ascii += 1
        if _EMAIL_RE.search(msg):
            pii_email_count += 1
        if _SCAM_LURE_RE.search(msg):
            scam_lure_matches += 1

    # Redact phone-number or email-like senders so personal identifiers are never emitted.
    top_senders_safe = [
        {
            "sender": (
                "<REDACTED_EMAIL>"
                if "@" in k
                else ("<REDACTED_PHONE>" if _PHONE_LIKE_RE.search(k) else k)
            ),
            "count": v,
        }
        for k, v in sender_counts.most_common(5)
    ]

    denom = benign_total or 1
    return {
        "total_rows": len(rows),
        "is_phishing_original_counts": dict(phish_counts),
        "benign_total": benign_total,
        "classification_status_benign": dict(cls_status_benign),
        "synthetic_share_in_benign": round(cls_status_benign.get("synthetic", 0) / denom, 4),
        "auto_not_otp_share_in_benign": round(cls_status_benign.get("auto_not_otp", 0) / denom, 4),
        "verified_success_share_in_benign": round(cls_status_benign.get("success", 0) / denom, 4),
        "sender_present_counts": {"present": sender_present[True], "absent": sender_present[False]},
        "dlt_header_benign_count": dlt_headers,
        "short_no_sender_le40_count": short_no_sender,
        "top_senders_redacted": top_senders_safe,
        "predicted_is_otp_benign": dict(otp_flag_benign),
        "predicted_otp_intent_top": dict(otp_intent_benign.most_common(12)),
        "india_term_benign_count": india_terms,
        "india_term_benign_share": round(india_terms / denom, 4),
        "non_ascii_benign_count": non_ascii,
        "non_ascii_benign_share": round(non_ascii / denom, 4),
        "pii_email_count_in_benign": pii_email_count,
        "scam_lure_regex_matches_in_benign": scam_lure_matches,
    }


def evaluate_promotion_gates(
    *,
    baseline_txn_fpr: float,
    candidate_txn_fpr: float,
    independent_smishing_recall: float,
    mendeley_smishing_recall: float,
    realistic_modern_phishing_fnr: float,
    independent_balanced_brier: float,
    realistic_brier: float,
    zero_leakage: bool,
) -> dict[str, bool]:
    """Evaluate all pre-declared Module 13 promotion gates deterministically."""
    return {
        "independent_smishing_recall_ge_0_95": independent_smishing_recall
        >= PROMOTION_GATES["min_independent_smishing_recall"],
        "mendeley_smishing_recall_ge_0_95": mendeley_smishing_recall
        >= PROMOTION_GATES["min_mendeley_smishing_recall"],
        "independent_txn_fpr_drop_ge_30pp": candidate_txn_fpr
        <= (baseline_txn_fpr - PROMOTION_GATES["min_independent_txn_fpr_drop_pp"] + 1e-12),
        "realistic_modern_phishing_fnr_le_0_25": realistic_modern_phishing_fnr
        <= PROMOTION_GATES["max_realistic_modern_phishing_fnr"],
        "independent_balanced_brier_le_0_15": independent_balanced_brier
        <= PROMOTION_GATES["max_independent_brier_score"],
        "realistic_brier_le_0_15": realistic_brier <= PROMOTION_GATES["max_realistic_brier_score"],
        "zero_template_and_source_leakage": bool(zero_leakage),
    }


def _simple_recall(y_pred_arr, mask_arr) -> tuple[int, int, float, list[float]]:
    import numpy as np

    total = int(np.sum(mask_arr))
    if total == 0:
        return 0, 0, 0.0, [0.0, 0.0]
    hits = int(np.sum(y_pred_arr[mask_arr] == 1))
    return hits, total, round(hits / total, 4), wilson_ci_pure(hits, total)


def _simple_fpr(y_pred_arr, mask_arr) -> tuple[int, int, float, list[float]]:
    import numpy as np

    total = int(np.sum(mask_arr))
    if total == 0:
        return 0, 0, 0.0, [0.0, 0.0]
    fps = int(np.sum(y_pred_arr[mask_arr] == 1))
    return fps, total, round(fps / total, 4), wilson_ci_pure(fps, total)


def _category_breakdown(categories: list[str], y_true, y_pred, y_score) -> dict[str, dict[str, object]]:
    import numpy as np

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
            "error_rate_ci95": wilson_ci_pure(errs, len(idxs)),
            "mean_score": round(float(np.mean(ss)), 4),
        }
    return out


def _build_char_word_union():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.pipeline import FeatureUnion

    return FeatureUnion(
        [
            ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=25_000, sublinear_tf=True)),
            (
                "char",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    min_df=3,
                    max_features=35_000,
                    sublinear_tf=True,
                ),
            ),
        ]
    )


def run_independent_evaluation(output_dir: Path) -> dict[str, object]:
    import numpy as np
    import pandas as pd
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.svm import LinearSVC

    from app.ml.approved_types import APPROVED_MODEL_TYPES
    from app.ml.artifacts import load_model_artifact
    from app.ml.data_prep import (
        SMS_SPAM_LABEL_MAP,
        extract_message_group_key,
        grouped_train_val_test_split,
        normalize_message_for_dedup,
        prepare_message_dataset,
    )
    from app.ml.eval_datasets import (
        EVAL_DATASET_VERSION,
        REALISTIC_MESSAGE_EVAL,
        compute_eval_dataset_sha256,
    )
    from app.ml.features import preprocess_message
    from app.ml.module11_experiments import metrics_with_ci, tune_threshold_on_validation, wilson_ci
    from app.ml.module12_sms_experiments import (
        normalize_imc25_text,
        preprocess_message_no_mask_tokens,
    )

    output_dir.mkdir(parents=True, exist_ok=True)
    eval_prov = json.loads((PROVENANCE_DIR / "realistic_eval_v1.json").read_text(encoding="utf-8"))
    eval_sha = compute_eval_dataset_sha256()
    if eval_prov.get("dataset_sha256") != eval_sha:
        raise AssertionError("realistic_eval_v1.json SHA-256 mismatch!")

    z_prov = json.loads((PROVENANCE_DIR / "zenodo_mixed_smishing.json").read_text(encoding="utf-8"))
    z_path = RAW_M13_DIR / "zenodo_mixed_smishing.csv"
    z_sha = _sha256_file(z_path)
    if z_sha != z_prov.get("sha256"):
        raise AssertionError("zenodo_mixed_smishing.csv SHA-256 mismatch!")

    # 1. Forensic audit of Module 12's hf_sample_10k.csv (never emit PII).
    hf_path = RAW_M12_DIR / "hf_sample_10k.csv"
    with hf_path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        hf_rows_raw = list(csv.DictReader(handle))
    hf_audit = audit_hf_sample10k_rows(hf_rows_raw)
    hf_audit["sha256"] = _sha256_file(hf_path)

    # 2. Load existing runtime msg-v1.0.0 artifact.
    v1_model, v1_meta = load_model_artifact(
        MODELS_DIR / "scam-detection",
        approved_types=APPROVED_MODEL_TYPES["scam-detection"],
    )

    # 3. Load training/benchmark corpora (UCI, Mendeley, IMC25, HF benign).
    uci_raw = pd.read_csv(
        RAW_DIR / "sms_spam" / "SMSSpamCollection",
        sep="\t",
        header=None,
        names=["label", "message"],
        encoding="utf-8",
        on_bad_lines="skip",
    )
    uci_clean, _ = prepare_message_dataset(uci_raw, label_map=SMS_SPAM_LABEL_MAP, dataset_name="sms_spam")
    uci_clean = uci_clean[["message", "label", "group"]].copy()
    uci_clean["raw_label"] = uci_clean["label"].map({0: "ham", 1: "spam"})
    uci_clean["source"] = "uci_2011"
    uci_norm = set(uci_clean["message"].map(normalize_message_for_dedup))

    m_df = pd.read_csv(RAW_M11_DIR / "mendeley_sms" / "Dataset_5971.csv", encoding="utf-8", encoding_errors="replace")
    m_df = m_df.rename(columns={"LABEL": "raw_label", "TEXT": "message"})
    m_df["raw_label"] = m_df["raw_label"].astype(str).str.strip().str.lower()
    m_df["message"] = m_df["message"].astype(str).str.strip()
    m_df = m_df[m_df["raw_label"].isin({"ham", "spam", "smishing"}) & (m_df["message"].str.len() >= 2)].copy()
    m_df["label"] = m_df["raw_label"].map({"ham": 0, "spam": 1, "smishing": 1}).astype(int)
    m_df["norm"] = m_df["message"].map(normalize_message_for_dedup)
    m_df = m_df.drop_duplicates(subset=["norm"]).reset_index(drop=True)
    m_new = m_df[~m_df["norm"].isin(uci_norm)][["message", "label", "raw_label"]].copy()
    m_new["group"] = m_new["message"].map(extract_message_group_key)
    m_new["source"] = "mendeley_2022_new"

    s10_raw = pd.read_csv(hf_path, encoding="utf-8", encoding_errors="replace")
    s10_benign = s10_raw[s10_raw["is_phishing_original"].astype(str).str.lower() == "false"].copy()
    s10_benign["message"] = s10_benign["sms_text"].astype(str).str.strip()
    s10_benign["classification_status"] = s10_benign["classification_status"].astype(str).str.strip()
    s10_benign = s10_benign[s10_benign["message"].str.len() >= 4].copy()
    s10_benign["norm"] = s10_benign["message"].map(normalize_message_for_dedup)
    s10_benign = s10_benign.drop_duplicates(subset=["norm"]).reset_index(drop=True)
    s10_benign = s10_benign[~s10_benign["norm"].isin(uci_norm)].copy()
    s10_m12 = (
        s10_benign.sample(n=4_000, random_state=RANDOM_SEED).reset_index(drop=True)
        if len(s10_benign) > 4_000
        else s10_benign.copy()
    )
    s10_m12_clean = s10_m12[["message"]].copy()
    s10_m12_clean["label"] = 0
    s10_m12_clean["raw_label"] = "benign_transactional"
    s10_m12_clean["group"] = s10_m12_clean["message"].map(extract_message_group_key)
    s10_m12_clean["source"] = "hf_sample10k_benign"

    s10_success = s10_benign[
        (s10_benign["classification_status"] == "success")
        & (s10_benign["message"].map(is_ascii_only))
    ][["message"]].copy()
    s10_success["label"] = 0
    s10_success["raw_label"] = "benign_success_ascii"
    s10_success["group"] = s10_success["message"].map(extract_message_group_key)
    s10_success["source"] = "hf_sample10k_success_ascii"

    imc_raw = pd.read_csv(RAW_M12_DIR / "imc25_smishing.csv", encoding="utf-8", encoding_errors="replace")
    imc_en = imc_raw[imc_raw["language"].astype(str).str.lower() == "english"].copy()
    imc_en["raw_date"] = imc_en["time"].astype(str).str.slice(0, 10)
    imc_en["iso_date"] = imc_en["raw_date"].where(imc_en["raw_date"].str.match(_ISO_DATE_RE), "")
    imc_en["message"] = imc_en["text"].map(normalize_imc25_text)
    imc_en = imc_en[imc_en["message"].str.len() >= 10].copy()
    imc_en["norm"] = imc_en["message"].map(normalize_message_for_dedup)
    imc_en = imc_en.drop_duplicates(subset=["norm"]).reset_index(drop=True)
    imc_en_sample = (
        imc_en.sample(n=4_000, random_state=RANDOM_SEED).reset_index(drop=True)
        if len(imc_en) > 4_000
        else imc_en.copy()
    )
    imc_clean = imc_en_sample[["message"]].copy()
    imc_clean["label"] = 1
    imc_clean["raw_label"] = "imc25_smishing"
    imc_clean["group"] = imc_clean["message"].map(extract_message_group_key)
    imc_clean["source"] = "imc25_english"

    # Build training pools excluding BOTH exact normalized matches and template-group matches
    # against realistic-eval-v1.0.0.
    eval_norms = {normalize_message_for_dedup(s.text) for s in REALISTIC_MESSAGE_EVAL}
    eval_groups = {extract_message_group_key(s.text) for s in REALISTIC_MESSAGE_EVAL}
    realistic_pool_exclusions: dict[str, dict[str, int]] = {}

    def _finalize_pool(parts: list[pd.DataFrame], pool_name: str) -> pd.DataFrame:
        df = pd.concat(parts, ignore_index=True)
        df["norm"] = df["message"].map(normalize_message_for_dedup)
        df = df.drop_duplicates(subset=["norm"]).reset_index(drop=True)
        norm_match = df["norm"].isin(eval_norms)
        group_match = (~norm_match) & df["group"].isin(eval_groups)
        realistic_pool_exclusions[pool_name] = {
            "exact_norm_removed": int(norm_match.sum()),
            "template_group_removed": int(group_match.sum()),
        }
        df = df[~(norm_match | group_match)].reset_index(drop=True)
        leak = compute_leakage_counts(
            train_norms=set(df["norm"]),
            train_groups=set(df["group"]),
            eval_norms=eval_norms,
            eval_groups=eval_groups,
        )
        if not leak["zero_leakage"]:
            raise AssertionError(f"realistic-eval-v1.0.0 leakage detected in {pool_name}: {leak}")
        return df

    pool_m12 = _finalize_pool([uci_clean, m_new, s10_m12_clean, imc_clean], "pool_m12")
    pool_clean_hf = _finalize_pool([uci_clean, m_new, s10_success, imc_clean], "pool_clean_hf")
    pool_no_hf = _finalize_pool([uci_clean, m_new, imc_clean], "pool_no_hf")

    # 4. Load & audit Zenodo 25485809 with explicit pre-filter row-count reconciliation.
    z_raw_df = pd.read_csv(z_path, encoding="utf-8", encoding_errors="replace")
    z_original_rows = len(z_raw_df)
    z_raw_df["src_group"] = z_raw_df["objectID"].map(classify_zenodo_source)
    z_raw_df["raw_label"] = z_raw_df["label"].astype(str).str.strip().str.lower()
    z_raw_df["msg_is_null"] = z_raw_df["message"].isna()
    z_raw_df["message"] = z_raw_df["message"].fillna("").astype(str).str.strip()

    invalid_label_mask = ~z_raw_df["raw_label"].isin({"ham", "scam"})
    missing_msg_mask = (~invalid_label_mask) & z_raw_df["msg_is_null"]
    short_msg_mask = (~invalid_label_mask) & (~z_raw_df["msg_is_null"]) & (z_raw_df["message"].str.len() < 4)
    z_df = z_raw_df[~(invalid_label_mask | missing_msg_mask | short_msg_mask)].copy()

    zenodo_reconciliation = reconcile_row_counts(
        original_rows=z_original_rows,
        excluded_by_reason={
            "invalid_label": int(invalid_label_mask.sum()),
            "missing_message": int(missing_msg_mask.sum()),
            "short_message_lt4": int(short_msg_mask.sum()),
        },
        retained_rows=len(z_df),
    )
    if not zenodo_reconciliation["reconciled"]:
        raise AssertionError(f"Zenodo row reconciliation failed: {zenodo_reconciliation}")

    z_df["label"] = z_df["raw_label"].map({"ham": 0, "scam": 1}).astype(int)
    z_df["norm"] = z_df["message"].map(normalize_message_for_dedup)
    z_df["group"] = z_df["message"].map(extract_message_group_key)
    z_df["is_ascii"] = z_df["message"].map(is_ascii_only)
    z_df["is_txn"] = z_df["message"].map(lambda t: bool(_TXN_KW_RE.search(t)))

    all_train_norms = set(pool_m12["norm"]) | set(pool_clean_hf["norm"]) | set(pool_no_hf["norm"])
    all_train_groups = set(pool_m12["group"]) | set(pool_clean_hf["group"]) | set(pool_no_hf["group"])

    zenodo_audit: dict[str, dict[str, object]] = {}
    for src_name, sdf in z_df.groupby("src_group"):
        dedup_s = sdf.drop_duplicates(subset=["norm"])
        zenodo_audit[str(src_name)] = {
            "raw_rows": len(sdf),
            "dedup_rows": len(dedup_s),
            "label_counts": {k: int(v) for k, v in dedup_s["raw_label"].value_counts().items()},
            "txn_keyword_rows": int(dedup_s["is_txn"].sum()),
            "non_ascii_rows": int((~dedup_s["is_ascii"]).sum()),
            "pii_email_count": int(dedup_s["message"].map(lambda t: bool(_EMAIL_RE.search(t))).sum()),
            "overlap_with_training_norm": int(dedup_s["norm"].isin(all_train_norms).sum()),
            "overlap_with_training_group": int(dedup_s["group"].isin(all_train_groups).sum()),
            "included_in_independent_eval": str(src_name) in {"exais", "audr", "sms_gateway"},
        }

    # Strictly keep ONLY non-overlapping exais + audr + sms_gateway rows (zero amo/mis, zero norm/group leak).
    ind_df = z_df[z_df["src_group"].isin({"exais", "audr", "sms_gateway"})].copy()
    ind_df = ind_df.drop_duplicates(subset=["norm"]).reset_index(drop=True)
    ind_pre_leak = len(ind_df)
    ind_df = ind_df[
        (~ind_df["norm"].isin(all_train_norms)) & (~ind_df["group"].isin(all_train_groups))
    ].reset_index(drop=True)
    ind_removed_leak = ind_pre_leak - len(ind_df)

    # Computed zero-leakage verification (replaces hardcoded True).
    ind_leakage = compute_leakage_counts(
        train_norms=all_train_norms,
        train_groups=all_train_groups,
        eval_norms=set(ind_df["norm"]),
        eval_groups=set(ind_df["group"]),
    )
    if not ind_leakage["zero_leakage"]:
        raise AssertionError(f"Independent eval leakage detected: {ind_leakage}")

    ind_ham_total = int((ind_df["label"] == 0).sum())
    ind_scam_df = ind_df[ind_df["label"] == 1]
    ind_ham_df = ind_df[ind_df["label"] == 0]
    bal_n = min(len(ind_ham_df), len(ind_scam_df))
    ind_bal_df = pd.concat(
        [
            ind_ham_df.sample(n=bal_n, random_state=RANDOM_SEED),
            ind_scam_df.sample(n=bal_n, random_state=RANDOM_SEED),
        ],
        ignore_index=True,
    )

    # Precompute masks on full independent evaluation set.
    y_ind = ind_df["label"].to_numpy()
    y_bal = ind_bal_df["label"].to_numpy()
    ind_exais_all = (ind_df["src_group"] == "exais").to_numpy()
    ind_exais_txn = (ind_exais_all & ind_df["is_txn"].to_numpy())
    ind_audr_all = (ind_df["src_group"] == "audr").to_numpy()
    ind_audr_txn = (ind_audr_all & ind_df["is_txn"].to_numpy())
    ind_audr_ascii = (ind_audr_all & ind_df["is_ascii"].to_numpy())
    ind_audr_non_ascii = (ind_audr_all & (~ind_df["is_ascii"].to_numpy()))
    ind_txn_all_ham = ((ind_df["label"] == 0) & ind_df["is_txn"]).to_numpy()
    ind_gw_all = (ind_df["src_group"] == "sms_gateway").to_numpy()
    ind_gw_ascii = (ind_gw_all & ind_df["is_ascii"].to_numpy())
    ind_gw_non_ascii = (ind_gw_all & (~ind_df["is_ascii"].to_numpy()))

    # Precompute preprocessed texts for evaluation sets.
    eval_raw = [s.text for s in REALISTIC_MESSAGE_EVAL]
    eval_y = np.asarray([s.label for s in REALISTIC_MESSAGE_EVAL], dtype=int)
    eval_cats = [s.category for s in REALISTIC_MESSAGE_EVAL]

    ind_raw = ind_df["message"].tolist()
    bal_raw = ind_bal_df["message"].tolist()

    X_ind_std = [preprocess_message(t) for t in ind_raw]
    X_bal_std = [preprocess_message(t) for t in bal_raw]
    X_ev_std = [preprocess_message(t) for t in eval_raw]

    X_ind_nomask = [preprocess_message_no_mask_tokens(t) for t in ind_raw]
    X_bal_nomask = [preprocess_message_no_mask_tokens(t) for t in bal_raw]
    X_ev_nomask = [preprocess_message_no_mask_tokens(t) for t in eval_raw]

    # Build canonical shared Mendeley smishing holdout from pool_m12 so EVERY candidate
    # is evaluated on the exact same Mendeley smishing rows with zero train/val leakage.
    tr_m12, va_m12, te_m12 = grouped_train_val_test_split(pool_m12, seed=RANDOM_SEED)
    canonical_mendeley_smish_df = te_m12[te_m12["raw_label"] == "smishing"].reset_index(drop=True)
    smish_holdout_norms = set(canonical_mendeley_smish_df["norm"])
    smish_holdout_groups = set(canonical_mendeley_smish_df["group"])

    pool_clean_hf_aligned = pool_clean_hf[
        (~pool_clean_hf["norm"].isin(smish_holdout_norms))
        & (~pool_clean_hf["group"].isin(smish_holdout_groups))
    ].reset_index(drop=True)
    pool_no_hf_aligned = pool_no_hf[
        (~pool_no_hf["norm"].isin(smish_holdout_norms))
        & (~pool_no_hf["group"].isin(smish_holdout_groups))
    ].reset_index(drop=True)

    tr_clean, va_clean, te_clean = grouped_train_val_test_split(pool_clean_hf_aligned, seed=RANDOM_SEED)
    tr_nohf, va_nohf, te_nohf = grouped_train_val_test_split(pool_no_hf_aligned, seed=RANDOM_SEED)

    split_leakage_report: dict[str, dict[str, object]] = {}
    for label_name, a, b, c in (
        ("pool_m12", tr_m12, va_m12, te_m12),
        ("pool_clean_hf", tr_clean, va_clean, te_clean),
        ("pool_no_hf", tr_nohf, va_nohf, te_nohf),
    ):
        l_ab = compute_leakage_counts(
            train_norms=set(a["norm"]), train_groups=set(a["group"]),
            eval_norms=set(b["norm"]), eval_groups=set(b["group"]),
        )
        l_ac = compute_leakage_counts(
            train_norms=set(a["norm"]), train_groups=set(a["group"]),
            eval_norms=set(c["norm"]), eval_groups=set(c["group"]),
        )
        l_bc = compute_leakage_counts(
            train_norms=set(b["norm"]), train_groups=set(b["group"]),
            eval_norms=set(c["norm"]), eval_groups=set(c["group"]),
        )
        l_mish = compute_leakage_counts(
            train_norms=set(a["norm"]) | set(b["norm"]),
            train_groups=set(a["group"]) | set(b["group"]),
            eval_norms=smish_holdout_norms,
            eval_groups=smish_holdout_groups,
        )
        ok = bool(
            l_ab["zero_leakage"] and l_ac["zero_leakage"] and l_bc["zero_leakage"] and l_mish["zero_leakage"]
        )
        split_leakage_report[label_name] = {
            "train_val": l_ab,
            "train_test": l_ac,
            "val_test": l_bc,
            "train_val_vs_canonical_mendeley": l_mish,
            "zero_leakage": ok,
        }
        if not ok:
            raise AssertionError(f"Split/holdout leakage detected in {label_name}: {split_leakage_report[label_name]}")

    canonical_smish_std = [preprocess_message(t) for t in canonical_mendeley_smish_df["message"].tolist()]
    canonical_smish_nomask = [
        preprocess_message_no_mask_tokens(t) for t in canonical_mendeley_smish_df["message"].tolist()
    ]

    def _score_candidate(
        model,
        thr: float,
        *,
        X_ind: list[str],
        X_bal: list[str],
        X_ev: list[str],
        X_smish: list[str],
    ) -> dict[str, object]:
        ind_sc = model.predict_proba(X_ind)[:, 1]
        bal_sc = model.predict_proba(X_bal)[:, 1]
        ev_sc = model.predict_proba(X_ev)[:, 1]
        ind_pred = (ind_sc >= thr).astype(int)
        bal_pred = (bal_sc >= thr).astype(int)
        ev_pred = (ev_sc >= thr).astype(int)

        if X_smish:
            sm_sc = model.predict_proba(X_smish)[:, 1]
            sm_hits = int(np.sum(sm_sc >= thr))
            sm_total = len(X_smish)
            sm_rec = round(sm_hits / sm_total, 4)
            sm_ci = wilson_ci(sm_hits, sm_total)
        else:
            sm_hits, sm_total, sm_rec, sm_ci = 0, 0, 0.0, [0.0, 0.0]

        def _fpr_block(mask):
            fps, tot, rate, ci = _simple_fpr(ind_pred, mask)
            return {"fp": fps, "total": tot, "fpr": rate, "ci95": ci}

        def _rec_block(mask):
            hits, tot, rate, ci = _simple_recall(ind_pred, mask)
            return {"tp": hits, "total": tot, "recall": rate, "ci95": ci}

        return {
            "threshold": thr,
            "independent_full": metrics_with_ci(y_ind, ind_pred, ind_sc),
            "independent_balanced": metrics_with_ci(y_bal, bal_pred, bal_sc),
            "threshold_matched_independent_balanced": compute_threshold_matched_metrics(
                y_bal.tolist(), bal_sc.tolist(), target_fpr=0.05, target_tpr=0.95
            ),
            "threshold_matched_realistic_eval": compute_threshold_matched_metrics(
                eval_y.tolist(), ev_sc.tolist(), target_fpr=0.05, target_tpr=0.95
            ),
            "by_source_and_language": {
                "exais_all_ham": _fpr_block(ind_exais_all),
                "exais_txn_ham": _fpr_block(ind_exais_txn),
                "audr_all_ham": _fpr_block(ind_audr_all),
                "audr_txn_ham": _fpr_block(ind_audr_txn),
                "audr_ascii_ham": _fpr_block(ind_audr_ascii),
                "audr_non_ascii_ham": _fpr_block(ind_audr_non_ascii),
                "independent_all_txn_ham": _fpr_block(ind_txn_all_ham),
                "sms_gateway_all_scam": _rec_block(ind_gw_all),
                "sms_gateway_ascii_scam": _rec_block(ind_gw_ascii),
                "sms_gateway_non_ascii_scam": _rec_block(ind_gw_non_ascii),
            },
            "mendeley_held_out_smishing": {
                "tp": sm_hits,
                "total": sm_total,
                "recall": sm_rec,
                "ci95": sm_ci,
            },
            "realistic_eval": metrics_with_ci(eval_y, ev_pred, ev_sc),
            "realistic_by_category": _category_breakdown(eval_cats, eval_y, ev_pred, ev_sc),
        }

    candidates_out: dict[str, dict[str, object]] = {
        "existing_msg_v1_uci_only": _score_candidate(
            v1_model,
            0.5,
            X_ind=X_ind_std,
            X_bal=X_bal_std,
            X_ev=X_ev_std,
            X_smish=canonical_smish_std,
        ),
    }

    specs = [
        (
            "m12_char_word_linear_svc",
            Pipeline(
                [
                    ("features", _build_char_word_union()),
                    ("clf", CalibratedClassifierCV(LinearSVC(class_weight="balanced", C=0.5, random_state=RANDOM_SEED), cv=3)),
                ]
            ),
            (tr_m12, va_m12, te_m12),
            False,
        ),
        (
            "m13_clean_no_synthetic_char_word_svc",
            Pipeline(
                [
                    ("features", _build_char_word_union()),
                    ("clf", CalibratedClassifierCV(LinearSVC(class_weight="balanced", C=0.5, random_state=RANDOM_SEED), cv=3)),
                ]
            ),
            (tr_clean, va_clean, te_clean),
            False,
        ),
        (
            "m13_no_hf_char_word_svc",
            Pipeline(
                [
                    ("features", _build_char_word_union()),
                    ("clf", CalibratedClassifierCV(LinearSVC(class_weight="balanced", C=0.5, random_state=RANDOM_SEED), cv=3)),
                ]
            ),
            (tr_nohf, va_nohf, te_nohf),
            False,
        ),
        (
            "m13_no_hf_word_logreg",
            Pipeline(
                [
                    ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=25_000, sublinear_tf=True)),
                    # alpha = 1 / C = 1 / 2.0 = 0.5 (replaces deprecated C parameter in sklearn 1.10+).
                    ("clf", LogisticRegression(alpha=0.5, max_iter=1000, class_weight="balanced", random_state=RANDOM_SEED)),
                ]
            ),
            (tr_nohf, va_nohf, te_nohf),
            False,
        ),
        (
            "m13_clean_no_mask_char_word_svc",
            Pipeline(
                [
                    ("features", _build_char_word_union()),
                    ("clf", CalibratedClassifierCV(LinearSVC(class_weight="balanced", C=0.5, random_state=RANDOM_SEED), cv=3)),
                ]
            ),
            (tr_clean, va_clean, te_clean),
            True,
        ),
    ]

    for name, pipe, (tr_df, va_df, te_df), nomask in specs:
        fn = preprocess_message_no_mask_tokens if nomask else preprocess_message
        Xtr = [fn(t) for t in tr_df["message"].tolist()]
        Xva = [fn(t) for t in va_df["message"].tolist()]
        ytr = tr_df["label"].to_numpy()
        yva = va_df["label"].to_numpy()

        pipe.fit(Xtr, ytr)
        va_sc = pipe.predict_proba(Xva)[:, 1]
        tuned = tune_threshold_on_validation(yva, va_sc, max_fpr=0.05)

        entry = _score_candidate(
            pipe,
            tuned["threshold"],
            X_ind=X_ind_nomask if nomask else X_ind_std,
            X_bal=X_bal_nomask if nomask else X_bal_std,
            X_ev=X_ev_nomask if nomask else X_ev_std,
            X_smish=canonical_smish_nomask if nomask else canonical_smish_std,
        )
        entry["threshold_tuned_on_val"] = tuned
        entry["train_rows"] = len(tr_df)
        entry["val_rows"] = len(va_df)
        entry["test_rows"] = len(te_df)
        entry["train_class_dist"] = {
            "legit_0": int((ytr == 0).sum()),
            "malicious_1": int((ytr == 1).sum()),
        }
        candidates_out[name] = entry

    # Compute zero_leakage dynamically from all verified overlap checks.
    computed_zero_leakage = bool(
        ind_leakage["zero_leakage"]
        and all(entry["zero_leakage"] for entry in split_leakage_report.values())
    )

    baseline_ind_txn_fpr = float(
        candidates_out["existing_msg_v1_uci_only"]["by_source_and_language"]["independent_all_txn_ham"]["fpr"]
    )
    gate_results: dict[str, dict[str, object]] = {}
    any_promoted_eligible = False
    for name, r in candidates_out.items():
        if name == "existing_msg_v1_uci_only":
            continue
        ind_smish_rec = float(r["by_source_and_language"]["sms_gateway_all_scam"]["recall"])
        m_smish_rec = float(r["mendeley_held_out_smishing"]["recall"])
        ind_txn_fpr = float(r["by_source_and_language"]["independent_all_txn_ham"]["fpr"])
        real_mod_fnr = float(r["realistic_by_category"]["scam_modern_phishing"]["error_rate"])
        ind_brier = float(r["independent_balanced"]["brier_score"])
        real_brier = float(r["realistic_eval"]["brier_score"])
        checks = evaluate_promotion_gates(
            baseline_txn_fpr=baseline_ind_txn_fpr,
            candidate_txn_fpr=ind_txn_fpr,
            independent_smishing_recall=ind_smish_rec,
            mendeley_smishing_recall=m_smish_rec,
            realistic_modern_phishing_fnr=real_mod_fnr,
            independent_balanced_brier=ind_brier,
            realistic_brier=real_brier,
            zero_leakage=computed_zero_leakage,
        )
        passed_all = all(checks.values())
        if passed_all:
            any_promoted_eligible = True
        gate_results[name] = {"checks": checks, "all_passed": passed_all}

    report: dict[str, object] = {
        "eval_dataset_version": EVAL_DATASET_VERSION,
        "eval_dataset_sha256": eval_sha,
        "zenodo_dataset_sha256": z_sha,
        "existing_runtime_model": {
            "model_version": v1_meta.get("model_version"),
            "artifact_sha256": v1_meta.get("artifact_sha256"),
        },
        "hf_sample_10k_forensic_audit": hf_audit,
        "zenodo_row_reconciliation": zenodo_reconciliation,
        "zenodo_25485809_audit": zenodo_audit,
        "realistic_eval_pool_exclusions": realistic_pool_exclusions,
        "split_and_holdout_leakage": split_leakage_report,
        "canonical_mendeley_holdout_count": len(canonical_mendeley_smish_df),
        "independent_eval_summary": {
            "total_rows": len(ind_df),
            "ham_rows": ind_ham_total,
            "scam_rows": len(ind_scam_df),
            "balanced_eval_rows": len(ind_bal_df),
            "removed_training_overlaps": ind_removed_leak,
            "norm_overlap_count": ind_leakage["norm_overlap_count"],
            "group_overlap_count": ind_leakage["group_overlap_count"],
            "zero_norm_overlap": ind_leakage["norm_overlap_count"] == 0,
            "zero_group_overlap": ind_leakage["group_overlap_count"] == 0,
            "zero_leakage_computed": computed_zero_leakage,
            "exais_txn_ham_count": int(np.sum(ind_exais_txn)),
            "audr_txn_ham_count": int(np.sum(ind_audr_txn)),
            "all_txn_ham_count": int(np.sum(ind_txn_all_ham)),
            "sms_gateway_ascii_count": int(np.sum(ind_gw_ascii)),
            "sms_gateway_non_ascii_count": int(np.sum(ind_gw_non_ascii)),
        },
        "hf_clean_success_ascii_rows": len(s10_success),
        "promotion_gates_spec": PROMOTION_GATES,
        "candidates": candidates_out,
        "promotion_gate_results": gate_results,
        "promotion_eligible": any_promoted_eligible,
        "runtime_action": (
            "CANDIDATE_ELIGIBLE_REVIEW_FOR_PROMOTION"
            if any_promoted_eligible
            else "KEEP_MSG_V1_PROMOTION_BLOCKED"
        ),
    }

    (output_dir / "module13_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    lines = [
        "# Module 13 — Independent Validation & Safe Message Model Promotion Report",
        "",
        f"- Runtime model kept during evaluation: `{v1_meta.get('model_version')}` (`{v1_meta.get('artifact_sha256')}`)",
        f"- Zenodo `25485809` SHA-256: `{z_sha}` (`CC BY 4.0`, original `{zenodo_reconciliation['original_rows']}` rows, excluded `{zenodo_reconciliation['excluded_total']}` `{zenodo_reconciliation['excluded_by_reason']}`, retained `{zenodo_reconciliation['retained_rows']}`)",
        f"- Untouched independent set: `{len(ind_df)}` rows (`{ind_ham_total}` ham / `{len(ind_scam_df)}` scam; `{ind_removed_leak}` overlapping rows removed; computed `norm_overlap={ind_leakage['norm_overlap_count']}`, `group_overlap={ind_leakage['group_overlap_count']}`)",
        f"- Canonical shared Mendeley `smishing` holdout: `n={len(canonical_mendeley_smish_df)}` (identical across all models)",
        f"- HF `sample_10k` forensic audit: benign `{hf_audit['benign_total']}` (`synthetic={hf_audit['classification_status_benign'].get('synthetic', 0)}`, `auto_not_otp={hf_audit['classification_status_benign'].get('auto_not_otp', 0)}`, `success={hf_audit['classification_status_benign'].get('success', 0)}`, India terms `{hf_audit['india_term_benign_share']:.1%}`, non-ASCII `{hf_audit['non_ascii_benign_share']:.1%}`, raw email PII rows `{hf_audit['pii_email_count_in_benign']}`)",
        f"- Decision: **`{report['runtime_action']}`**",
        "",
        "## Independent Evaluation Comparison (Untouched Zenodo ExAIS + audr + IEEE S&P 2024 SMS_Gateway)",
        "| Model | Thr | Bal F1 | Bal PR-AUC | Bal Brier | TPR@5%FPR | FPR@95%TPR | Ind Txn FPR | ExAIS Txn FPR | audr Txn FPR | GW Smish Rec | Mendeley Rec | Real F1 | Real Mod FNR | Real Brier | Gates |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]
    for name, r in candidates_out.items():
        ib = r["independent_balanced"]
        tm = r["threshold_matched_independent_balanced"]
        bs = r["by_source_and_language"]
        ms = r["mendeley_held_out_smishing"]
        rm = r["realistic_eval"]
        rm_fnr = r["realistic_by_category"]["scam_modern_phishing"]["error_rate"]
        gate_str = "BASE" if name == "existing_msg_v1_uci_only" else ("PASS" if gate_results[name]["all_passed"] else "FAIL")
        tpr5 = f"{tm['tpr_at_target_fpr']:.4f}" if tm["tpr_at_target_fpr"] is not None else "n/a"
        fpr95 = f"{tm['fpr_at_target_tpr']:.4f}" if tm["fpr_at_target_tpr"] is not None else "n/a"
        lines.append(
            f"| `{name}` | {r['threshold']:.3f} | {ib['f1']:.4f} | {ib['pr_auc']:.4f} | {ib['brier_score']:.4f} | "
            f"{tpr5} | {fpr95} | {bs['independent_all_txn_ham']['fpr']:.4f} | {bs['exais_txn_ham']['fpr']:.4f} | {bs['audr_txn_ham']['fpr']:.4f} | "
            f"{bs['sms_gateway_all_scam']['recall']:.4f} | {ms['recall']:.4f} | {rm['f1']:.4f} | {rm_fnr:.4f} | {rm['brier_score']:.4f} | {gate_str} |"
        )
    (output_dir / "module13_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("MODULE13_INDEPENDENT_EVAL_OK")
    print("\n".join(lines))
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Module 13 forensic audit and independent SMS evaluation.")
    parser.add_argument("--output-dir", type=Path, default=MODELS_DIR / "module13-report")
    args = parser.parse_args()
    run_independent_evaluation(args.output_dir)


if __name__ == "__main__":
    main()

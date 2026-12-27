r"""Module 14 Unicode ablation, model comparison, and strict promotion-gate experiments.

Keeps all experimental Unicode normalization strictly isolated from the runtime
``msg-v1.0.0`` artifact and ``app.ml.features.preprocess_message()``.
Reuses all Module 13 Phase 1 hardened evaluation checks:
- Pre-filter Zenodo ``25485809`` row reconciliation (``25,852 -> 25,825``).
- Exact normalized-text, template-group, and source-level leakage checks.
- Canonical shared Mendeley ``smishing`` holdout (``n=63``) identical across models.
- Threshold-matched metrics (``TPR@5%FPR``, ``FPR@95%TPR``) + Wilson 95% CIs.
- Pre-declared promotion gates (never weakened).

All heavy ML imports are deferred inside ``run_module14_experiments()``.

Usage (from backend/ directory):
    python -m app.ml.module14_sms_experiments --output-dir ../ml-models/module14-report
"""

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from app.ml.unicode_norm import NORMALIZATION_MODES, NormalizationMode, normalize_unicode

PROJECT_ROOT = Path(__file__).resolve().parents[3]
RAW_DIR = PROJECT_ROOT / "datasets" / "raw"
RAW_M11_DIR = RAW_DIR / "m11"
RAW_M12_DIR = RAW_DIR / "m12"
RAW_M13_DIR = RAW_DIR / "m13"
PROVENANCE_DIR = PROJECT_ROOT / "datasets" / "provenance"
MODELS_DIR = PROJECT_ROOT / "ml-models"
RANDOM_SEED = 42

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TXN_KW_RE = re.compile(
    r"\b(otp|debited|credited|a/c|acct|account|order|delivered|delivery|shipped|"
    r"pnr|flight|booking|appointment|txn|transaction|upi|imps|neft|inr|rs\.?|"
    r"balance|statement|invoice|receipt|payment|verification code|parcel|due on|"
    r"renew|renewal|fee|eur|usd|gbp|ngn|funds|bill|billing|checking|debit)\b",
    re.IGNORECASE,
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compute_source_overlap_report(
    *,
    train_sources: set[str],
    eval_sources: set[str],
) -> dict[str, object]:
    """Verify training and independent evaluation datasets share zero source IDs."""
    overlap = sorted(train_sources & eval_sources)
    return {
        "train_sources": sorted(train_sources),
        "eval_sources": sorted(eval_sources),
        "source_overlap": overlap,
        "source_overlap_count": len(overlap),
        "zero_source_leakage": len(overlap) == 0,
    }


def summarize_unicode_telemetry(texts: list[str], mode: NormalizationMode) -> dict[str, object]:
    """Aggregate PII-safe Unicode normalization transform statistics across texts."""
    transform_counts: Counter[str] = Counter()
    mixed_script = 0
    confusable_hits = 0
    changed_texts = 0
    zero_width_total = 0
    control_total = 0
    combining_total = 0
    suspicious_comb_total = 0
    leet_tokens_total = 0

    for text in texts:
        res = normalize_unicode(text, mode=mode)
        if res.normalized_text != res.original_text:
            changed_texts += 1
        if res.is_mixed_script:
            mixed_script += 1
        if res.has_confusable_substitution:
            confusable_hits += 1
        zero_width_total += res.removed_zero_width_count
        control_total += res.removed_control_count
        combining_total += res.removed_combining_marks_count
        suspicious_comb_total += res.suspicious_combining_mark_clusters
        leet_tokens_total += res.leetspeak_tokens_folded
        for name in res.applied_transforms:
            transform_counts[name] += 1

    denom = len(texts) or 1
    return {
        "mode": mode,
        "text_count": len(texts),
        "changed_texts": changed_texts,
        "changed_share": round(changed_texts / denom, 4),
        "mixed_script_texts": mixed_script,
        "confusable_substitution_texts": confusable_hits,
        "removed_zero_width_chars": zero_width_total,
        "removed_control_chars": control_total,
        "removed_combining_marks": combining_total,
        "suspicious_combining_mark_clusters": suspicious_comb_total,
        "leetspeak_tokens_folded": leet_tokens_total,
        "transform_counts": dict(transform_counts.most_common()),
    }


def extract_obfuscation_feature_row(text: str) -> list[float]:
    """Extract compact numeric Unicode-obfuscation cues from raw text (mode ``E_full``)."""
    res = normalize_unicode(text, mode="E_full")
    return [
        float(res.is_mixed_script),
        float(res.has_confusable_substitution),
        float(min(res.removed_zero_width_count, 10)) / 10.0,
        float(min(res.suspicious_combining_mark_clusters, 10)) / 10.0,
        float(min(res.removed_control_count, 10)) / 10.0,
        float(min(res.leetspeak_tokens_folded, 10)) / 10.0,
    ]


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


def _build_char_only_vectorizer():
    from sklearn.feature_extraction.text import TfidfVectorizer

    return TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        min_df=3,
        max_features=40_000,
        sublinear_tf=True,
    )


def run_module14_experiments(output_dir: Path) -> dict[str, object]:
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
    from app.ml.module12_sms_experiments import normalize_imc25_text
    from app.ml.module13_independent_eval import (
        PROMOTION_GATES,
        _category_breakdown,
        _simple_fpr,
        _simple_recall,
        classify_zenodo_source,
        compute_leakage_counts,
        compute_threshold_matched_metrics,
        evaluate_promotion_gates,
        is_ascii_only,
        reconcile_row_counts,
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

    # Load existing runtime msg-v1.0.0 artifact (baseline; untouched).
    v1_model, v1_meta = load_model_artifact(
        MODELS_DIR / "scam-detection",
        approved_types=APPROVED_MODEL_TYPES["scam-detection"],
    )

    # Load training corpora (UCI, Mendeley, HF sample-10k benign, IMC25 English).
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

    hf_path = RAW_M12_DIR / "hf_sample_10k.csv"
    s10_raw = pd.read_csv(hf_path, encoding="utf-8", encoding_errors="replace")
    s10_benign = s10_raw[s10_raw["is_phishing_original"].astype(str).str.lower() == "false"].copy()
    s10_benign["message"] = s10_benign["sms_text"].astype(str).str.strip()
    s10_benign = s10_benign[s10_benign["message"].str.len() >= 4].copy()
    s10_benign["norm"] = s10_benign["message"].map(normalize_message_for_dedup)
    s10_benign = s10_benign.drop_duplicates(subset=["norm"]).reset_index(drop=True)
    s10_benign = s10_benign[~s10_benign["norm"].isin(uci_norm)].copy()
    s10_sample = (
        s10_benign.sample(n=4_000, random_state=RANDOM_SEED).reset_index(drop=True)
        if len(s10_benign) > 4_000
        else s10_benign.copy()
    )
    s10_clean = s10_sample[["message"]].copy()
    s10_clean["label"] = 0
    s10_clean["raw_label"] = "benign_transactional"
    s10_clean["group"] = s10_clean["message"].map(extract_message_group_key)
    s10_clean["source"] = "hf_sample10k_benign"

    imc_raw = pd.read_csv(RAW_M12_DIR / "imc25_smishing.csv", encoding="utf-8", encoding_errors="replace")
    imc_en = imc_raw[imc_raw["language"].astype(str).str.lower() == "english"].copy()
    imc_en["raw_date"] = imc_en["time"].astype(str).str.slice(0, 10)
    imc_en["iso_date"] = imc_en["raw_date"].where(imc_en["raw_date"].str.match(_ISO_DATE_RE), "")
    imc_en["message"] = imc_en["text"].map(normalize_imc25_text)
    imc_en = imc_en[imc_en["message"].str.len() >= 10].copy()
    imc_en["norm"] = imc_en["message"].map(normalize_message_for_dedup)
    imc_en = imc_en.drop_duplicates(subset=["norm"]).reset_index(drop=True)
    imc_sample = (
        imc_en.sample(n=4_000, random_state=RANDOM_SEED).reset_index(drop=True)
        if len(imc_en) > 4_000
        else imc_en.copy()
    )
    imc_clean = imc_sample[["message"]].copy()
    imc_clean["label"] = 1
    imc_clean["raw_label"] = "imc25_smishing"
    imc_clean["group"] = imc_clean["message"].map(extract_message_group_key)
    imc_clean["source"] = "imc25_english"

    eval_norms = {normalize_message_for_dedup(s.text) for s in REALISTIC_MESSAGE_EVAL}
    eval_groups = {extract_message_group_key(s.text) for s in REALISTIC_MESSAGE_EVAL}

    pool = pd.concat([uci_clean, m_new, s10_clean, imc_clean], ignore_index=True)
    pool["norm"] = pool["message"].map(normalize_message_for_dedup)
    pool = pool.drop_duplicates(subset=["norm"]).reset_index(drop=True)
    norm_match = pool["norm"].isin(eval_norms)
    group_match = (~norm_match) & pool["group"].isin(eval_groups)
    pool = pool[~(norm_match | group_match)].reset_index(drop=True)

    realistic_leak = compute_leakage_counts(
        train_norms=set(pool["norm"]),
        train_groups=set(pool["group"]),
        eval_norms=eval_norms,
        eval_groups=eval_groups,
    )
    if not realistic_leak["zero_leakage"]:
        raise AssertionError(f"realistic-eval-v1.0.0 leakage detected: {realistic_leak}")

    train_df, val_df, test_df = grouped_train_val_test_split(pool, seed=RANDOM_SEED)
    canonical_smish_df = test_df[test_df["raw_label"] == "smishing"].reset_index(drop=True)
    split_leak = compute_leakage_counts(
        train_norms=set(train_df["norm"]) | set(val_df["norm"]),
        train_groups=set(train_df["group"]) | set(val_df["group"]),
        eval_norms=set(test_df["norm"]),
        eval_groups=set(test_df["group"]),
    )
    if not split_leak["zero_leakage"]:
        raise AssertionError(f"Internal split leakage detected: {split_leak}")

    # Load & reconcile Zenodo 25485809 untouched independent eval set.
    z_raw_df = pd.read_csv(z_path, encoding="utf-8", encoding_errors="replace")
    z_original_rows = len(z_raw_df)
    z_raw_df["src_group"] = z_raw_df["objectID"].map(classify_zenodo_source)
    z_raw_df["raw_label"] = z_raw_df["label"].astype(str).str.strip().str.lower()
    z_raw_df["msg_is_null"] = z_raw_df["message"].isna()
    z_raw_df["message"] = z_raw_df["message"].fillna("").astype(str).str.strip()

    inv_mask = ~z_raw_df["raw_label"].isin({"ham", "scam"})
    miss_mask = (~inv_mask) & z_raw_df["msg_is_null"]
    short_mask = (~inv_mask) & (~z_raw_df["msg_is_null"]) & (z_raw_df["message"].str.len() < 4)
    z_df = z_raw_df[~(inv_mask | miss_mask | short_mask)].copy()

    z_recon = reconcile_row_counts(
        original_rows=z_original_rows,
        excluded_by_reason={
            "invalid_label": int(inv_mask.sum()),
            "missing_message": int(miss_mask.sum()),
            "short_message_lt4": int(short_mask.sum()),
        },
        retained_rows=len(z_df),
    )
    if not z_recon["reconciled"]:
        raise AssertionError(f"Zenodo reconciliation failed: {z_recon}")

    z_df["label"] = z_df["raw_label"].map({"ham": 0, "scam": 1}).astype(int)
    z_df["norm"] = z_df["message"].map(normalize_message_for_dedup)
    z_df["group"] = z_df["message"].map(extract_message_group_key)
    z_df["is_ascii"] = z_df["message"].map(is_ascii_only)
    z_df["is_txn"] = z_df["message"].map(lambda t: bool(_TXN_KW_RE.search(t)))

    pool_norms = set(pool["norm"])
    pool_groups = set(pool["group"])
    ind_df = z_df[z_df["src_group"].isin({"exais", "audr", "sms_gateway"})].copy()
    ind_df = ind_df.drop_duplicates(subset=["norm"]).reset_index(drop=True)
    ind_pre_leak = len(ind_df)
    ind_df = ind_df[(~ind_df["norm"].isin(pool_norms)) & (~ind_df["group"].isin(pool_groups))].reset_index(drop=True)
    ind_removed_leak = ind_pre_leak - len(ind_df)

    ind_leak = compute_leakage_counts(
        train_norms=pool_norms,
        train_groups=pool_groups,
        eval_norms=set(ind_df["norm"]),
        eval_groups=set(ind_df["group"]),
    )
    source_leak = compute_source_overlap_report(
        train_sources=set(pool["source"].astype(str)),
        eval_sources=set(ind_df["src_group"].astype(str)),
    )
    computed_zero_leakage = bool(
        ind_leak["zero_leakage"]
        and realistic_leak["zero_leakage"]
        and split_leak["zero_leakage"]
        and source_leak["zero_source_leakage"]
    )
    if not computed_zero_leakage:
        raise AssertionError(
            f"Leakage check failed: ind={ind_leak} realistic={realistic_leak} split={split_leak} source={source_leak}"
        )

    ind_ham_df = ind_df[ind_df["label"] == 0]
    ind_scam_df = ind_df[ind_df["label"] == 1]
    bal_n = min(len(ind_ham_df), len(ind_scam_df))
    ind_bal_df = pd.concat(
        [
            ind_ham_df.sample(n=bal_n, random_state=RANDOM_SEED),
            ind_scam_df.sample(n=bal_n, random_state=RANDOM_SEED),
        ],
        ignore_index=True,
    )

    y_tr = train_df["label"].to_numpy()
    y_va = val_df["label"].to_numpy()
    y_ind = ind_df["label"].to_numpy()
    y_bal = ind_bal_df["label"].to_numpy()
    eval_raw = [s.text for s in REALISTIC_MESSAGE_EVAL]
    eval_y = np.asarray([s.label for s in REALISTIC_MESSAGE_EVAL], dtype=int)
    eval_cats = [s.category for s in REALISTIC_MESSAGE_EVAL]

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

    tr_raw = train_df["message"].tolist()
    va_raw = val_df["message"].tolist()
    ind_raw = ind_df["message"].tolist()
    bal_raw = ind_bal_df["message"].tolist()
    smish_raw = canonical_smish_df["message"].tolist()

    # Precompute Unicode transform telemetry on independent eval subsets (PII-safe counts only).
    unicode_telemetry: dict[str, dict[str, object]] = {
        mode: {
            "ind_ham": summarize_unicode_telemetry(ind_ham_df["message"].tolist(), mode),
            "ind_sms_gateway_scam": summarize_unicode_telemetry(ind_scam_df["message"].tolist(), mode),
            "realistic_eval": summarize_unicode_telemetry(eval_raw, mode),
        }
        for mode in NORMALIZATION_MODES
    }

    # Cache normalized + preprocessed texts per mode so ablations stay fast and deterministic.
    prep_cache: dict[NormalizationMode, dict[str, list[str]]] = {}
    for mode in NORMALIZATION_MODES:
        def _prep(texts: list[str], m: NormalizationMode = mode) -> list[str]:
            return [preprocess_message(normalize_unicode(t, mode=m).normalized_text) for t in texts]

        prep_cache[mode] = {
            "tr": _prep(tr_raw),
            "va": _prep(va_raw),
            "ind": _prep(ind_raw),
            "bal": _prep(bal_raw),
            "ev": _prep(eval_raw),
            "smish": _prep(smish_raw),
        }

    def _eval_model(model, thr: float, mode: NormalizationMode) -> dict[str, object]:
        d = prep_cache[mode]
        ind_sc = model.predict_proba(d["ind"])[:, 1]
        bal_sc = model.predict_proba(d["bal"])[:, 1]
        ev_sc = model.predict_proba(d["ev"])[:, 1]
        sm_sc = model.predict_proba(d["smish"])[:, 1]
        ind_pred = (ind_sc >= thr).astype(int)
        bal_pred = (bal_sc >= thr).astype(int)
        ev_pred = (ev_sc >= thr).astype(int)
        sm_hits = int(np.sum(sm_sc >= thr))
        sm_total = len(sm_sc)

        def _fpr_blk(mask):
            fps, tot, rate, ci = _simple_fpr(ind_pred, mask)
            return {"fp": fps, "total": tot, "fpr": rate, "ci95": ci}

        def _rec_blk(mask):
            hits, tot, rate, ci = _simple_recall(ind_pred, mask)
            return {"tp": hits, "total": tot, "recall": rate, "ci95": ci}

        return {
            "normalization_mode": mode,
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
                "exais_all_ham": _fpr_blk(ind_exais_all),
                "exais_txn_ham": _fpr_blk(ind_exais_txn),
                "audr_all_ham": _fpr_blk(ind_audr_all),
                "audr_txn_ham": _fpr_blk(ind_audr_txn),
                "audr_ascii_ham": _fpr_blk(ind_audr_ascii),
                "audr_non_ascii_ham": _fpr_blk(ind_audr_non_ascii),
                "independent_all_txn_ham": _fpr_blk(ind_txn_all_ham),
                "sms_gateway_all_scam": _rec_blk(ind_gw_all),
                "sms_gateway_ascii_scam": _rec_blk(ind_gw_ascii),
                "sms_gateway_non_ascii_scam": _rec_blk(ind_gw_non_ascii),
            },
            "mendeley_held_out_smishing": {
                "tp": sm_hits,
                "total": sm_total,
                "recall": round(sm_hits / sm_total, 4) if sm_total else 0.0,
                "ci95": wilson_ci(sm_hits, sm_total),
            },
            "realistic_eval": metrics_with_ci(eval_y, ev_pred, ev_sc),
            "realistic_by_category": _category_breakdown(eval_cats, eval_y, ev_pred, ev_sc),
        }

    candidates: dict[str, dict[str, object]] = {
        "existing_msg_v1_uci_only": _eval_model(v1_model, 0.5, "A_original"),
    }

    # Unicode normalization ablation (A–E) with identical char+word calibrated LinearSVC.
    ablation_specs: list[tuple[str, object, NormalizationMode]] = [
        (
            f"m14_svc_{mode}",
            Pipeline(
                [
                    ("features", _build_char_word_union()),
                    ("clf", CalibratedClassifierCV(LinearSVC(class_weight="balanced", C=0.5, random_state=RANDOM_SEED), cv=3)),
                ]
            ),
            mode,
        )
        for mode in NORMALIZATION_MODES
    ]

    # Additional model family comparisons (char-only, compact word LogReg, word+char LogReg).
    family_specs: list[tuple[str, object, NormalizationMode]] = [
        (
            "m14_char_only_svc_D",
            Pipeline(
                [
                    ("char", _build_char_only_vectorizer()),
                    ("clf", CalibratedClassifierCV(LinearSVC(class_weight="balanced", C=0.5, random_state=RANDOM_SEED), cv=3)),
                ]
            ),
            "D_nfkc_zw_confusables",
        ),
        (
            "m14_word_logreg_compact_E",
            Pipeline(
                [
                    ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=20_000, sublinear_tf=True)),
                    ("clf", LogisticRegression(alpha=0.5, max_iter=1000, class_weight="balanced", random_state=RANDOM_SEED)),
                ]
            ),
            "E_full",
        ),
        (
            "m14_word_char_logreg_D",
            Pipeline(
                [
                    ("features", _build_char_word_union()),
                    ("clf", LogisticRegression(alpha=0.5, max_iter=1000, class_weight="balanced", random_state=RANDOM_SEED)),
                ]
            ),
            "D_nfkc_zw_confusables",
        ),
    ]

    for name, pipe, mode in ablation_specs + family_specs:
        d = prep_cache[mode]
        pipe.fit(d["tr"], y_tr)
        va_sc = pipe.predict_proba(d["va"])[:, 1]
        tuned = tune_threshold_on_validation(y_va, va_sc, max_fpr=0.05)
        entry = _eval_model(pipe, tuned["threshold"], mode)
        entry["threshold_tuned_on_val"] = tuned
        candidates[name] = entry

    # Experimental candidate: TF-IDF (word+char, E_full) + explicit Unicode obfuscation cues.
    from scipy.sparse import csr_matrix, hstack

    d_e = prep_cache["E_full"]
    vec_obf = _build_char_word_union()
    X_tr_txt = vec_obf.fit_transform(d_e["tr"])
    X_va_txt = vec_obf.transform(d_e["va"])
    X_ind_txt = vec_obf.transform(d_e["ind"])
    X_bal_txt = vec_obf.transform(d_e["bal"])
    X_ev_txt = vec_obf.transform(d_e["ev"])
    X_sm_txt = vec_obf.transform(d_e["smish"])

    def _obf_mat(texts: list[str]):
        return csr_matrix(np.asarray([extract_obfuscation_feature_row(t) for t in texts], dtype=np.float64))

    X_tr_obf = hstack([X_tr_txt, _obf_mat(tr_raw)], format="csr")
    X_va_obf = hstack([X_va_txt, _obf_mat(va_raw)], format="csr")
    X_ind_obf = hstack([X_ind_txt, _obf_mat(ind_raw)], format="csr")
    X_bal_obf = hstack([X_bal_txt, _obf_mat(bal_raw)], format="csr")
    X_ev_obf = hstack([X_ev_txt, _obf_mat(eval_raw)], format="csr")
    X_sm_obf = hstack([X_sm_txt, _obf_mat(smish_raw)], format="csr")

    clf_obf = LogisticRegression(alpha=0.5, max_iter=1000, class_weight="balanced", random_state=RANDOM_SEED)
    clf_obf.fit(X_tr_obf, y_tr)
    va_sc_obf = clf_obf.predict_proba(X_va_obf)[:, 1]
    tuned_obf = tune_threshold_on_validation(y_va, va_sc_obf, max_fpr=0.05)
    thr_obf = tuned_obf["threshold"]

    ind_sc_o = clf_obf.predict_proba(X_ind_obf)[:, 1]
    bal_sc_o = clf_obf.predict_proba(X_bal_obf)[:, 1]
    ev_sc_o = clf_obf.predict_proba(X_ev_obf)[:, 1]
    sm_sc_o = clf_obf.predict_proba(X_sm_obf)[:, 1]
    ind_pred_o = (ind_sc_o >= thr_obf).astype(int)
    bal_pred_o = (bal_sc_o >= thr_obf).astype(int)
    ev_pred_o = (ev_sc_o >= thr_obf).astype(int)
    sm_hits_o = int(np.sum(sm_sc_o >= thr_obf))
    sm_tot_o = len(sm_sc_o)

    def _fpr_o(mask):
        fps, tot, rate, ci = _simple_fpr(ind_pred_o, mask)
        return {"fp": fps, "total": tot, "fpr": rate, "ci95": ci}

    def _rec_o(mask):
        hits, tot, rate, ci = _simple_recall(ind_pred_o, mask)
        return {"tp": hits, "total": tot, "recall": rate, "ci95": ci}

    candidates["m14_word_char_obf_signals_logreg_E"] = {
        "normalization_mode": "E_full+obf_features",
        "threshold": thr_obf,
        "threshold_tuned_on_val": tuned_obf,
        "independent_full": metrics_with_ci(y_ind, ind_pred_o, ind_sc_o),
        "independent_balanced": metrics_with_ci(y_bal, bal_pred_o, bal_sc_o),
        "threshold_matched_independent_balanced": compute_threshold_matched_metrics(
            y_bal.tolist(), bal_sc_o.tolist(), target_fpr=0.05, target_tpr=0.95
        ),
        "threshold_matched_realistic_eval": compute_threshold_matched_metrics(
            eval_y.tolist(), ev_sc_o.tolist(), target_fpr=0.05, target_tpr=0.95
        ),
        "by_source_and_language": {
            "exais_all_ham": _fpr_o(ind_exais_all),
            "exais_txn_ham": _fpr_o(ind_exais_txn),
            "audr_all_ham": _fpr_o(ind_audr_all),
            "audr_txn_ham": _fpr_o(ind_audr_txn),
            "audr_ascii_ham": _fpr_o(ind_audr_ascii),
            "audr_non_ascii_ham": _fpr_o(ind_audr_non_ascii),
            "independent_all_txn_ham": _fpr_o(ind_txn_all_ham),
            "sms_gateway_all_scam": _rec_o(ind_gw_all),
            "sms_gateway_ascii_scam": _rec_o(ind_gw_ascii),
            "sms_gateway_non_ascii_scam": _rec_o(ind_gw_non_ascii),
        },
        "mendeley_held_out_smishing": {
            "tp": sm_hits_o,
            "total": sm_tot_o,
            "recall": round(sm_hits_o / sm_tot_o, 4) if sm_tot_o else 0.0,
            "ci95": wilson_ci(sm_hits_o, sm_tot_o),
        },
        "realistic_eval": metrics_with_ci(eval_y, ev_pred_o, ev_sc_o),
        "realistic_by_category": _category_breakdown(eval_cats, eval_y, ev_pred_o, ev_sc_o),
    }

    baseline_ind_txn_fpr = float(
        candidates["existing_msg_v1_uci_only"]["by_source_and_language"]["independent_all_txn_ham"]["fpr"]
    )
    gate_results: dict[str, dict[str, object]] = {}
    any_eligible = False
    for name, r in candidates.items():
        if name == "existing_msg_v1_uci_only":
            continue
        checks = evaluate_promotion_gates(
            baseline_txn_fpr=baseline_ind_txn_fpr,
            candidate_txn_fpr=float(r["by_source_and_language"]["independent_all_txn_ham"]["fpr"]),
            independent_smishing_recall=float(r["by_source_and_language"]["sms_gateway_all_scam"]["recall"]),
            mendeley_smishing_recall=float(r["mendeley_held_out_smishing"]["recall"]),
            realistic_modern_phishing_fnr=float(r["realistic_by_category"]["scam_modern_phishing"]["error_rate"]),
            independent_balanced_brier=float(r["independent_balanced"]["brier_score"]),
            realistic_brier=float(r["realistic_eval"]["brier_score"]),
            zero_leakage=computed_zero_leakage,
        )
        all_ok = all(checks.values())
        if all_ok:
            any_eligible = True
        gate_results[name] = {"checks": checks, "all_passed": all_ok}

    report: dict[str, object] = {
        "eval_dataset_version": EVAL_DATASET_VERSION,
        "eval_dataset_sha256": eval_sha,
        "zenodo_dataset_sha256": z_sha,
        "existing_runtime_model": {
            "model_version": v1_meta.get("model_version"),
            "artifact_sha256": v1_meta.get("artifact_sha256"),
        },
        "dataset_summary": {
            "train_rows": len(train_df),
            "val_rows": len(val_df),
            "test_rows": len(test_df),
            "canonical_mendeley_holdout_count": len(canonical_smish_df),
            "zenodo_row_reconciliation": z_recon,
            "independent_eval_rows": len(ind_df),
            "independent_ham_rows": len(ind_ham_df),
            "independent_scam_rows": len(ind_scam_df),
            "independent_balanced_rows": len(ind_bal_df),
            "independent_removed_overlaps": ind_removed_leak,
        },
        "leakage_checks": {
            "independent_eval": ind_leak,
            "realistic_eval": realistic_leak,
            "internal_split": split_leak,
            "source_level": source_leak,
            "zero_leakage_computed": computed_zero_leakage,
        },
        "unicode_telemetry": unicode_telemetry,
        "promotion_gates_spec": PROMOTION_GATES,
        "candidates": candidates,
        "promotion_gate_results": gate_results,
        "promotion_eligible": any_eligible,
        "runtime_action": (
            "CANDIDATE_ELIGIBLE_REVIEW_FOR_PROMOTION"
            if any_eligible
            else "MODULE14_COMPLETE_MODEL_PROMOTION_BLOCKED"
        ),
    }

    (output_dir / "module14_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    lines = [
        "# Module 14 — SMS Security Reliability Upgrade Report",
        "",
        f"- Runtime model kept: `{v1_meta.get('model_version')}` (`{v1_meta.get('artifact_sha256')}`)",
        f"- Zenodo `25485809`: original `{z_recon['original_rows']}`, excluded `{z_recon['excluded_total']}` `{z_recon['excluded_by_reason']}`, retained `{z_recon['retained_rows']}`",
        f"- Independent eval: `{len(ind_df)}` rows (`{len(ind_ham_df)}` ham / `{len(ind_scam_df)}` scam; `{ind_removed_leak}` overlaps removed; `zero_leakage_computed={computed_zero_leakage}`)",
        f"- Decision: **`{report['runtime_action']}`**",
        "",
        "| Model | Mode | Thr | Bal F1 | Bal PR-AUC | Bal Brier | TPR@5%FPR | FPR@95%TPR | Ind Txn FPR | audr Txn | GW Rec | GW ASCII / Non-ASCII | Mendeley | Real F1 | Real Mod FNR | Real Brier | Gates |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]
    for name, r in candidates.items():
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
            f"| `{name}` | `{r['normalization_mode']}` | {r['threshold']:.3f} | {ib['f1']:.4f} | {ib['pr_auc']:.4f} | {ib['brier_score']:.4f} | "
            f"{tpr5} | {fpr95} | {bs['independent_all_txn_ham']['fpr']:.4f} | {bs['audr_txn_ham']['fpr']:.4f} | "
            f"{bs['sms_gateway_all_scam']['recall']:.4f} | {bs['sms_gateway_ascii_scam']['recall']:.4f} / {bs['sms_gateway_non_ascii_scam']['recall']:.4f} | "
            f"{ms['recall']:.4f} | {rm['f1']:.4f} | {rm_fnr:.4f} | {rm['brier_score']:.4f} | {gate_str} |"
        )
    (output_dir / "module14_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("MODULE14_SMS_EXPERIMENTS_OK")
    print("\n".join(lines))
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Module 14 Unicode ablation and model experiments.")
    parser.add_argument("--output-dir", type=Path, default=MODELS_DIR / "module14-report")
    args = parser.parse_args()
    run_module14_experiments(args.output_dir)


if __name__ == "__main__":
    main()

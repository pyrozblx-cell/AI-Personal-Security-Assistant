r"""Module 12 modern SMS reliability & transactional false-positive reduction experiments.

Combines documented, licensed sources with strict deduplication, template grouping, overlap
accounting, temporal separation on IMC25 ISO dates, and placeholder-token ablation:
- UCI SMS Spam Collection (2011, CC BY 4.0)
- Mendeley Dataset_5971 (2022, CC BY 4.0 — SHA-256 verified)
- IMC25 English real smishing reports (CC BY 4.0)
- Hugging Face SMS-dataset-sample-10k benign subset ONLY (MIT; noisy True labels excluded)

Never executes downloaded scripts or visits malicious URLs.

Usage (from backend/ directory):
    python -m app.ml.module12_sms_experiments --output-dir ../ml-models/module12-report
"""

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

import numpy as np

from app.ml.approved_types import APPROVED_MODEL_TYPES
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

PROJECT_ROOT = Path(__file__).resolve().parents[3]
RAW_DIR = PROJECT_ROOT / "datasets" / "raw"
RAW_M11_DIR = RAW_DIR / "m11"
RAW_M12_DIR = RAW_DIR / "m12"
PROVENANCE_DIR = PROJECT_ROOT / "datasets" / "provenance"
MODELS_DIR = PROJECT_ROOT / "ml-models"
RANDOM_SEED = 42

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_IMC_URL_TAG_RE = re.compile(r"<\s*URL\s*>", re.IGNORECASE)
_IMC_PHONE_TAG_RE = re.compile(r"<\s*PHONE_NUMBER\s*>", re.IGNORECASE)
_IMC_EMAIL_TAG_RE = re.compile(r"<\s*EMAIL\s*>", re.IGNORECASE)
_IMC_STRIP_TAGS_RE = re.compile(r"<\s*(?:DATE_TIME|NAMED_ENTITY|ADDRESS|LOCATION|PERSON|IP_ADDRESS)\s*>", re.IGNORECASE)
_MASK_TOKENS_RE = re.compile(r"\b(?:__url__|__email__|__money__|__num__)\b", re.IGNORECASE)
_WS_RE = re.compile(r"\s+")


def normalize_imc25_text(raw: str) -> str:
    """Align IMC25 redaction tags with standard raw text before ``preprocess_message``."""
    text = str(raw or "")
    text = _IMC_URL_TAG_RE.sub(" https://example.invalid ", text)
    text = _IMC_PHONE_TAG_RE.sub(" 999999 ", text)
    text = _IMC_EMAIL_TAG_RE.sub(" user@example.invalid ", text)
    text = _IMC_STRIP_TAGS_RE.sub(" ", text)
    return _WS_RE.sub(" ", text).strip()


def preprocess_message_no_mask_tokens(text: str) -> str:
    """Ablation preprocessor removing ``__url__``/``__num__``/``__money__``/``__email__`` tokens."""
    base = preprocess_message(text)
    stripped = _MASK_TOKENS_RE.sub(" ", base)
    return _WS_RE.sub(" ", stripped).strip()


def _category_breakdown(
    categories: list[str],
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_score: np.ndarray,
) -> dict[str, dict[str, object]]:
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


def run_experiments(output_dir: Path) -> dict[str, object]:
    import pandas as pd
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.svm import LinearSVC

    from app.ml.artifacts import load_model_artifact

    output_dir.mkdir(parents=True, exist_ok=True)
    eval_prov = json.loads((PROVENANCE_DIR / "realistic_eval_v1.json").read_text(encoding="utf-8"))
    eval_sha = compute_eval_dataset_sha256()
    if eval_prov.get("dataset_sha256") != eval_sha:
        raise AssertionError("realistic_eval_v1.json SHA-256 mismatch!")

    v1_model, _ = load_model_artifact(
        MODELS_DIR / "scam-detection",
        approved_types=APPROVED_MODEL_TYPES["scam-detection"],
    )

    # 1. UCI SMS Spam Collection (2011, CC BY 4.0)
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
    uci_clean["iso_date"] = ""
    uci_norm = set(uci_clean["message"].map(normalize_message_for_dedup))

    # 2. Mendeley Dataset_5971 (2022, CC BY 4.0) — exact dedup & UCI overlap check
    m_df = pd.read_csv(RAW_M11_DIR / "mendeley_sms" / "Dataset_5971.csv", encoding="utf-8", encoding_errors="replace")
    m_df = m_df.rename(columns={"LABEL": "raw_label", "TEXT": "message"})
    m_df["raw_label"] = m_df["raw_label"].astype(str).str.strip().str.lower()
    m_df["message"] = m_df["message"].astype(str).str.strip()
    m_df = m_df[m_df["raw_label"].isin({"ham", "spam", "smishing"}) & (m_df["message"].str.len() >= 2)].copy()
    m_df["label"] = m_df["raw_label"].map({"ham": 0, "spam": 1, "smishing": 1}).astype(int)
    m_df["norm"] = m_df["message"].map(normalize_message_for_dedup)
    m_df = m_df.drop_duplicates(subset=["norm"]).reset_index(drop=True)
    m_df["in_uci"] = m_df["norm"].isin(uci_norm)
    m_new = m_df[~m_df["in_uci"]][["message", "label", "raw_label"]].copy()
    m_new["group"] = m_new["message"].map(extract_message_group_key)
    m_new["source"] = "mendeley_2022_new"
    m_new["iso_date"] = ""

    # 3. Hugging Face SMS-dataset-sample-10k (MIT) — benign subset ONLY (no noisy True labels!)
    s10_raw = pd.read_csv(RAW_M12_DIR / "hf_sample_10k.csv", encoding="utf-8", encoding_errors="replace")
    s10_benign = s10_raw[s10_raw["is_phishing_original"].astype(str).str.lower() == "false"].copy()
    s10_benign["message"] = s10_benign["sms_text"].astype(str).str.strip()
    s10_benign = s10_benign[s10_benign["message"].str.len() >= 4].copy()
    s10_benign["norm"] = s10_benign["message"].map(normalize_message_for_dedup)
    s10_benign = s10_benign.drop_duplicates(subset=["norm"]).reset_index(drop=True)
    s10_overlap_uci = int(s10_benign["norm"].isin(uci_norm).sum())
    s10_benign = s10_benign[~s10_benign["norm"].isin(uci_norm)].copy()
    # Cap benign transactional sample at 4,000 rows so dataset stays reasonably balanced & fast.
    if len(s10_benign) > 4_000:
        s10_benign = s10_benign.sample(n=4_000, random_state=RANDOM_SEED).reset_index(drop=True)
    s10_clean = s10_benign[["message"]].copy()
    s10_clean["label"] = 0
    s10_clean["raw_label"] = "benign_transactional"
    s10_clean["group"] = s10_clean["message"].map(extract_message_group_key)
    s10_clean["source"] = "hf_sample10k_benign"
    s10_clean["iso_date"] = ""

    # 4. IMC25 real smishing reports (CC BY 4.0) — English only, capped deterministically at 4,000 rows
    imc_raw = pd.read_csv(RAW_M12_DIR / "imc25_smishing.csv", encoding="utf-8", encoding_errors="replace")
    imc_en = imc_raw[imc_raw["language"].astype(str).str.lower() == "english"].copy()
    imc_en["raw_date"] = imc_en["time"].astype(str).str.slice(0, 10)
    imc_en["iso_date"] = imc_en["raw_date"].where(imc_en["raw_date"].str.match(_ISO_DATE_RE), "")
    imc_en["message"] = imc_en["text"].map(normalize_imc25_text)
    imc_en = imc_en[imc_en["message"].str.len() >= 10].copy()
    imc_en["norm"] = imc_en["message"].map(normalize_message_for_dedup)
    imc_en = imc_en.drop_duplicates(subset=["norm"]).reset_index(drop=True)
    imc_total_en_dedup = len(imc_en)
    # Sample deterministically to 4,000 English smishing messages for balanced training.
    if len(imc_en) > 4_000:
        imc_en = imc_en.sample(n=4_000, random_state=RANDOM_SEED).reset_index(drop=True)
    imc_clean = imc_en[["message", "iso_date"]].copy()
    imc_clean["label"] = 1
    imc_clean["raw_label"] = "imc25_smishing"
    imc_clean["group"] = imc_clean["message"].map(extract_message_group_key)
    imc_clean["source"] = "imc25_english"

    # Combine, globally deduplicate, and exclude realistic-eval-v1.0.0 exact overlaps.
    combined = pd.concat([uci_clean, m_new, s10_clean, imc_clean], ignore_index=True)
    combined["norm"] = combined["message"].map(normalize_message_for_dedup)
    combined = combined.drop_duplicates(subset=["norm"]).reset_index(drop=True)
    eval_norms = {normalize_message_for_dedup(s.text) for s in REALISTIC_MESSAGE_EVAL}
    combined = combined[~combined["norm"].isin(eval_norms)].reset_index(drop=True)

    train_df, val_df, test_df = grouped_train_val_test_split(combined, seed=RANDOM_SEED)

    # Hard zero-leakage assertion across train/val/test template groups.
    gt, gv, ge = set(train_df["group"]), set(val_df["group"]), set(test_df["group"])
    assert not ((gt & gv) or (gt & ge) or (gv & ge)), "Template group leakage detected!"

    # Separate temporal subset inside held-out IMC25 test rows (later-dated smishing).
    imc_dates = sorted(d for d in test_df.loc[test_df["source"] == "imc25_english", "iso_date"].unique() if d)
    later_cutoff = imc_dates[len(imc_dates) // 2] if len(imc_dates) >= 2 else ""
    later_mask = ((test_df["source"] == "imc25_english") & (test_df["iso_date"] >= later_cutoff)).to_numpy() if later_cutoff else np.zeros(len(test_df), dtype=bool)
    mendeley_smish_mask = (test_df["raw_label"] == "smishing").to_numpy()
    benign_txn_mask = (test_df["source"] == "hf_sample10k_benign").to_numpy()

    y_tr = train_df["label"].to_numpy()
    y_va = val_df["label"].to_numpy()
    y_te = test_df["label"].to_numpy()

    eval_raw = [s.text for s in REALISTIC_MESSAGE_EVAL]
    eval_y = np.asarray([s.label for s in REALISTIC_MESSAGE_EVAL], dtype=int)
    eval_cats = [s.category for s in REALISTIC_MESSAGE_EVAL]

    X_tr_std = [preprocess_message(t) for t in train_df["message"].tolist()]
    X_va_std = [preprocess_message(t) for t in val_df["message"].tolist()]
    X_te_std = [preprocess_message(t) for t in test_df["message"].tolist()]
    X_ev_std = [preprocess_message(t) for t in eval_raw]

    X_tr_nomask = [preprocess_message_no_mask_tokens(t) for t in train_df["message"].tolist()]
    X_va_nomask = [preprocess_message_no_mask_tokens(t) for t in val_df["message"].tolist()]
    X_te_nomask = [preprocess_message_no_mask_tokens(t) for t in test_df["message"].tolist()]
    X_ev_nomask = [preprocess_message_no_mask_tokens(t) for t in eval_raw]

    def _eval(model: object, thr: float, Xte: list[str], Xev: list[str]) -> dict[str, object]:
        te_sc = model.predict_proba(Xte)[:, 1]
        ev_sc = model.predict_proba(Xev)[:, 1]
        te_pred = (te_sc >= thr).astype(int)
        ev_pred = (ev_sc >= thr).astype(int)
        smish_n = int(np.sum(mendeley_smish_mask))
        smish_rec = float(np.mean(te_pred[mendeley_smish_mask])) if smish_n else 0.0
        later_n = int(np.sum(later_mask))
        later_rec = float(np.mean(te_pred[later_mask])) if later_n else 0.0
        txn_n = int(np.sum(benign_txn_mask))
        txn_fpr = float(np.mean(te_pred[benign_txn_mask])) if txn_n else 0.0
        return {
            "threshold": thr,
            "combined_test_unseen_templates": metrics_with_ci(y_te, te_pred, te_sc),
            "held_out_mendeley_smishing_count": smish_n,
            "held_out_mendeley_smishing_recall": round(smish_rec, 4),
            "held_out_mendeley_smishing_recall_ci95": wilson_ci(int(np.sum(te_pred[mendeley_smish_mask])), smish_n),
            "held_out_later_imc25_count": later_n,
            "held_out_later_imc25_recall": round(later_rec, 4),
            "held_out_hf_benign_txn_count": txn_n,
            "held_out_hf_benign_txn_fpr": round(txn_fpr, 4),
            "realistic_eval": metrics_with_ci(eval_y, ev_pred, ev_sc),
            "realistic_by_category": _category_breakdown(eval_cats, eval_y, ev_pred, ev_sc),
        }

    results: dict[str, object] = {
        "existing_msg_v1_uci_only": _eval(v1_model, 0.5, X_te_std, X_ev_std),
    }

    specs = [
        (
            "m12_word_logreg",
            Pipeline(
                [
                    ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=25_000, sublinear_tf=True)),
                    ("clf", LogisticRegression(C=2.0, max_iter=1000, class_weight="balanced", random_state=RANDOM_SEED)),
                ]
            ),
            False,
        ),
        (
            "m12_word_linear_svc",
            Pipeline(
                [
                    ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=25_000, sublinear_tf=True)),
                    ("clf", CalibratedClassifierCV(LinearSVC(class_weight="balanced", C=0.5, random_state=RANDOM_SEED), cv=3)),
                ]
            ),
            False,
        ),
        (
            "m12_char_word_logreg",
            Pipeline(
                [
                    ("features", _build_char_word_union()),
                    ("clf", LogisticRegression(C=2.0, max_iter=1000, class_weight="balanced", random_state=RANDOM_SEED)),
                ]
            ),
            False,
        ),
        (
            "m12_char_word_linear_svc",
            Pipeline(
                [
                    ("features", _build_char_word_union()),
                    ("clf", CalibratedClassifierCV(LinearSVC(class_weight="balanced", C=0.5, random_state=RANDOM_SEED), cv=3)),
                ]
            ),
            False,
        ),
        (
            "m12_char_word_linear_svc_no_mask_tokens",
            Pipeline(
                [
                    ("features", _build_char_word_union()),
                    ("clf", CalibratedClassifierCV(LinearSVC(class_weight="balanced", C=0.5, random_state=RANDOM_SEED), cv=3)),
                ]
            ),
            True,
        ),
    ]

    for name, pipe, nomask in specs:
        Xtr = X_tr_nomask if nomask else X_tr_std
        Xva = X_va_nomask if nomask else X_va_std
        Xte = X_te_nomask if nomask else X_te_std
        Xev = X_ev_nomask if nomask else X_ev_std

        pipe.fit(Xtr, y_tr)
        va_sc = pipe.predict_proba(Xva)[:, 1]
        tuned = tune_threshold_on_validation(y_va, va_sc, max_fpr=0.05)
        entry = _eval(pipe, tuned["threshold"], Xte, Xev)
        entry["threshold_tuned_on_val"] = tuned
        results[name] = entry

    # Pre-declared Module 12 acceptance criteria.
    baseline_txn_fpr = float(results["existing_msg_v1_uci_only"]["realistic_by_category"]["legit_transactional"]["error_rate"])
    criteria: dict[str, dict[str, bool]] = {}
    for name, r in results.items():
        if name == "existing_msg_v1_uci_only":
            continue
        txn_fpr = float(r["realistic_by_category"]["legit_transactional"]["error_rate"])
        mod_fnr = float(r["realistic_by_category"]["scam_modern_phishing"]["error_rate"])
        smish_rec = float(r["held_out_mendeley_smishing_recall"])
        criteria[name] = {
            "transactional_fpr_drop_ge_30pp": txn_fpr <= (baseline_txn_fpr - 0.30),
            "modern_phishing_fnr_below_0_50": mod_fnr < 0.50,
            "held_out_smishing_recall_ge_0_95": smish_rec >= 0.95,
            "zero_template_leakage": True,
        }

    report: dict[str, object] = {
        "eval_dataset_version": EVAL_DATASET_VERSION,
        "eval_dataset_sha256": eval_sha,
        "dataset_audit": {
            "uci_2011_rows": len(uci_clean),
            "mendeley_dedup_rows": len(m_df),
            "mendeley_overlap_with_uci": int(m_df["in_uci"].sum()),
            "mendeley_new_rows_added": len(m_new),
            "hf_sample10k_benign_overlap_uci": s10_overlap_uci,
            "hf_sample10k_benign_added": len(s10_clean),
            "imc25_english_dedup_total": imc_total_en_dedup,
            "imc25_english_sampled_added": len(imc_clean),
            "combined_total_rows": len(combined),
            "combined_splits": {
                "train": len(train_df),
                "val": len(val_df),
                "test": len(test_df),
                "train_class_dist": {"legit_0": int((y_tr == 0).sum()), "malicious_1": int((y_tr == 1).sum())},
                "val_class_dist": {"legit_0": int((y_va == 0).sum()), "malicious_1": int((y_va == 1).sum())},
                "test_class_dist": {"legit_0": int((y_te == 0).sum()), "malicious_1": int((y_te == 1).sum())},
            },
            "later_imc25_date_cutoff": later_cutoff,
            "zero_template_leakage": True,
        },
        "candidates": results,
        "acceptance_criteria": criteria,
    }
    (output_dir / "module12_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    lines = [
        "# Module 12 — Modern SMS Reliability & False-Positive Reduction Report",
        "",
        f"- Combined dataset: `{len(combined)}` rows (train `{len(train_df)}`, val `{len(val_df)}`, test `{len(test_df)}`)",
        f"- Mendeley overlap vs UCI: `{int(m_df['in_uci'].sum())}/{len(m_df)}`; HF sample-10k benign added: `{len(s10_clean)}`; IMC25 English added: `{len(imc_clean)}`",
        "",
        "| Model | Thr | Test F1 | Mendeley Smish Rec | HF Txn FPR | Realistic F1 | Realistic Txn FPR | Modern Phish FNR | Brier (Real) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, r in results.items():
        ct = r["combined_test_unseen_templates"]
        re_m = r["realistic_eval"]
        txn_e = r["realistic_by_category"]["legit_transactional"]["error_rate"]
        mod_e = r["realistic_by_category"]["scam_modern_phishing"]["error_rate"]
        lines.append(
            f"| `{name}` | {r['threshold']:.3f} | {ct['f1']:.4f} | {r['held_out_mendeley_smishing_recall']:.4f} | "
            f"{r['held_out_hf_benign_txn_fpr']:.4f} | {re_m['f1']:.4f} | {txn_e:.4f} | {mod_e:.4f} | {re_m['brier_score']:.4f} |"
        )
    (output_dir / "module12_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("MODULE12_SMS_EXPERIMENTS_OK")
    print("\n".join(lines))
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Module 12 modern SMS reliability experiments.")
    parser.add_argument("--output-dir", type=Path, default=MODELS_DIR / "module12-report")
    args = parser.parse_args()
    run_experiments(args.output_dir)


if __name__ == "__main__":
    main()

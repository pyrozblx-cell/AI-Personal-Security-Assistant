# Module 18 — Evaluation Protocol & Pre-Declared Promotion Gates

This protocol defines the controlled, leakage-free evaluation rules and immutable promotion gates used before any candidate SMS model may replace `msg-v1.0.0`.

## 1. Split & Leakage Controls
- **Source-grouped separation:** evaluation sources (`exais`, `audr`, `sms_gateway`) must have **`0` overlap** with training sources (`uci_2011`, `mendeley_2022_new`, `imc25_english`, `hf_sample10k_benign`).
- **Template-grouped & normalized-text checks:** computed dynamically (`compute_leakage_counts()`); evaluation fails if `norm_overlap_count > 0`, `group_overlap_count > 0`, or `source_overlap_count > 0`.
- **Canonical holdout alignment:** every candidate is evaluated on the **identical** Mendeley `smishing` holdout (`n=63`), untouched Zenodo balanced holdout (`n=5,422`), independent transactional ham (`n=633`), `SMS_Gateway` (`n=7,413`), and `realistic-eval-v1.0.0` (`n=42`).
- **Threshold selection:** validation split only (`val=2,249`), never tuned on independent test sets.
- **Temporal & source/script slices:** evaluated separately for `exais` (2015 Nigeria), `audr` (2026 EU), and `SMS_Gateway` ASCII vs. non-ASCII.

## 2. Required Metrics (Always Paired With Sample Counts `n`)
- Precision, Recall, F1, PR-AUC, ROC-AUC, Brier score, Confusion Matrix (`TN/FP/FN/TP`), FPR, FNR.
- Threshold-matched operating points: **`TPR@5%FPR`** and **`FPR@95%TPR`**.
- **Wilson 95% confidence intervals** on proportions (`recall`, `FPR`, `FNR`).
- Synthetic regression sets (`realistic-eval-v1.0.0`, `module17-v1.0.0`) are **never** presented as real-world prevalence or proof of real-world detection accuracy.

## 3. Immutable Pre-Declared Promotion Gates (All 7 Required)

| Gate | Threshold | Protects |
| :--- | :--- | :--- |
| `min_independent_smishing_recall` | **`>= 0.95`** on `SMS_Gateway` (`n=7,413`) | Modern smishing detection |
| `min_mendeley_smishing_recall` | **`>= 0.95`** on held-out Mendeley (`n=63`) | Cross-corpus smishing recall |
| `min_independent_txn_fpr_drop_pp` | **`>= 0.30`** drop vs baseline `0.7062` (i.e. **`<= 0.4062`** on `n=633`) | Legitimate transactional SMS protection |
| `max_realistic_modern_phishing_fnr` | **`<= 0.25`** on `realistic-eval-v1.0.0` | Modern phishing lures |
| `max_independent_brier_score` | **`<= 0.15`** on balanced Zenodo (`n=5,422`) | Out-of-distribution calibration |
| `max_realistic_brier_score` | **`<= 0.15`** on `realistic-eval-v1.0.0` (`n=42`) | Structural calibration |
| `require_zero_leakage` | **`True`** (`norm=0`, `group=0`, `source=0`) | Evaluation integrity |

**Anti-gaming rule:** Gates may **not** be weakened after inspecting candidate results, and difficult evaluation samples may **not** be removed to improve scores.

# Module 18 — Baseline Audit

**Verified against:** GitHub Actions run [`52151254480`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/52151254480) (`module14-report`, `dataset-provenance`, `reliability-report`), commit `0908f7b23d3dd499d592b79e0a11ad02e6fc7b52`.

## 1. Preserved Runtime Models & Defaults
- **URL model:** `url-v1.0.0` (only promoted version; unchanged).
- **Message model:** `msg-v1.0.0` (CI run `52151254480` archive SHA-256 `bc9b7bda67210bc607eb4de2e866ea70b0f3796134f329e0af2539c5ebfe8c66`; note archive SHA-256 varies across fresh CI retrains due to zip/metadata timestamps).
- **Promotion status:** **`MODEL_PROMOTION_BLOCKED`**.
- **Runtime defaults:** `ENABLE_ML=false`, `ENABLE_THREAT_INTEL=false`, `ENABLE_AUTH=false`.

## 2. Verified SMS Baseline (`existing_msg_v1_uci_only` / `msg-v1.0.0`, threshold `0.500`)

| Evaluation Set | `n` | Precision | Recall | F1 | ROC-AUC | PR-AUC | Brier | FPR | FNR | Confusion Matrix (`TN/FP/FN/TP`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Zenodo `25485809` balanced** (`2,711` ham / `2,711` scam, seed `42`) | 5,422 | 0.7153 | 0.8646 | 0.7829 | 0.7234 | 0.6288 | 0.2243 | 0.3442 | 0.1354 | `1,778 / 933 / 367 / 2,344` |
| **Independent transactional ham** (`exais` `443` + `audr` `190`) | 633 | — | — | — | — | — | — | **0.7062** (`70.6%`) | — | `audr`: `0.8526` (`n=190`), `exais`: `0.6433` (`n=443`) |
| **IEEE S&P 2024 `SMS_Gateway` smishing** (`3,812` ASCII / `3,601` non-ASCII) | 7,413 | — | 0.8604 | — | — | — | — | — | 0.1396 | ASCII `0.9213` / Non-ASCII `0.7959` |
| **Threshold-matched metrics** (balanced) | 5,422 | — | — | — | — | — | — | `FPR@95%TPR = 0.4087` | — | `TPR@5%FPR = 0.0063` |
| **Canonical Mendeley holdout (`smishing`)** | 63 | — | 0.9524 | — | — | — | — | — | 0.0476 | Held-out split |
| **`realistic-eval-v1.0.0`** (`16` benign / `26` suspicious) | 42 | 0.6471 | 0.4231 | 0.5116 | 0.7163 | 0.7951 | 0.3786 | 0.3750 | 0.5769 | `10 / 6 / 15 / 11`; **Modern phishing `FNR = 0.8750` (`87.5%`)** |

### Wilson 95% Confidence Intervals
- Balanced recall: `[0.8512, 0.8770]` · Balanced FPR: `[0.3265, 0.3622]` · Balanced FNR: `[0.1230, 0.1488]`.
- `realistic-eval-v1.0.0` recall: `[0.2554, 0.6105]` · FPR: `[0.1848, 0.6136]` · FNR: `[0.3895, 0.7446]` (wide intervals reflect small `n=42`).

## 3. Verified Dataset Splits & Reconciliation
- **Training/val/test internal splits (Module 14 experiments):** `train=8,995`, `val=2,249`, `test=2,811` (canonical Mendeley holdout `n=63`).
- **Zenodo `25485809` row reconciliation:** `25,852` original → `27` excluded (`short_message_lt4: 27`, `invalid_label: 0`, `missing_message: 0`) → `25,825` retained (`reconciled: true`).
- **Untouched independent eval:** `10,124` rows (`2,711` ham / `7,413` scam; `34` overlapping rows removed; `norm_overlap_count=0`, `group_overlap_count=0`, `source_overlap_count=0`).

## 4. Metric Definitions & Limitations
- **FPR:** `FP / (FP + TN)` on labeled ham (for transactional ham, `FP / 633`).
- **FNR:** `FN / (FN + TP)` on labeled scam/phishing.
- **Limitations:** `msg-v1.0.0` is trained on 2011 English UCI SMS Spam Collection; `realistic-eval-v1.0.0` (`n=42`) is a small synthetic regression benchmark and does **not** prove real-world prevalence.

# Module 11 — ML Reliability Improvement Report

**CI Evidence:** GitHub Actions run [`51974344577`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/51974344577) (Ubuntu, Python 3.12, `tests=340, skipped=0, failures=0, errors=0`, Ruff clean, Docker smoke test passed, 86 tracked files secret-scanned).

---

## 1. Root Causes Identified
1. **URL model (`url-v1.0.0`, PhiUSIIL-trained):**
   - In PhiUSIIL training data, **100.00%** of legitimate URLs use `https://` (`phish=45.71%`), **0.00%** have any path (`path_length > 0`), **0.00%** have any query, **0.00%** have special chars, and all have `num_slashes == 2.0`.
   - Adding a single trailing slash to `https://www.wikipedia.org` jumped the raw score from **`0.003114`** to **`0.999984`**.
   - On modern unseen-domain future URLs (PhreshPhish 2025-09→12), `url-v1.0.0` flagged **100.00%** of legitimate URLs (`TN=0/452`, `ROC-AUC=0.4257`, `Brier=0.6115`).
2. **Message model (`msg-v1.0.0`, UCI SMS Spam 2011):**
   - Top averaged `LinearSVC` weights: `__num__` (`+4.2872`), `__url__` (`+1.9440`), `__money__` (`+1.7794`).
   - Causes **75% FP** on modern benign transactional SMS (order IDs, receipts, times) and **87.5% FN** on modern OTP/bank phishing lacking 2011 UK spam terms.
   - **Data overlap audit:** `4,933` of `5,831` deduplicated rows (**84.6%**) in Mendeley `Dataset_5971` overlapped with the 2011 UCI SMS Spam Collection — only `898` rows were genuinely new (`543` total `smishing`).

---

## 2. Datasets, Licenses & Split Methodology
| Dataset | License | Role | Notes |
| :--- | :--- | :--- | :--- |
| [UCI PhiUSIIL (#967)](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) | CC BY 4.0 | Baseline URL train/test | Grouped by `eTLD+1` |
| [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) (`train-000` + `test-000`) | CC BY 4.0 | Modern URL temporal + unseen-domain train/val/test | Read metadata cols only (`url,label,date,target`); HTML ignored. Train `2024-07-04`→`2025-07-11` (`795` rows), Val `2025-07-12`→`2025-09-08` (`169` rows, unseen domains), Test `2025-09-08`→`2025-12-15` (`834` rows, unseen domains: `452` legit, `382` phish). |
| OpenPhish Community Feed | Community Terms (non-commercial/research) | Eval-only live phishing recall | `300` URLs (`78%` HTTPS, `100%` with path); never trained on, never visited |
| [UCI SMS Spam (#228)](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | CC BY 4.0 | Baseline message train/test | Grouped by template |
| [Mendeley SMS Phishing (`10.17632/f45bkkt8pr.1`)](https://data.mendeley.com/datasets/f45bkkt8pr) | CC BY 4.0 | Combined message experiment + `smishing` recall | Verified official SHA-256 `9bbf3188fdad81495d8e82825648b9b63b53fc86841a3d26c02629990b233cc3`; `Dataset_5971.csv` only (no Mendeley `.py` scripts executed). Combined dedup template-grouped split: train `3,875`, val `969`, test `1,211` (`51` held-out `smishing`). |
| `realistic-eval-v1.0.0` | MIT (project-authored) | Independent curated regression benchmark | `64` URLs + `42` messages, SHA-256 verified |

---

## 3. URL Model Results (Before vs After)

| Model | Val Thr | Phresh Test F1 | PR-AUC | ROC-AUC | Phresh FPR (95% CI) | Brier | OpenPhish Rec (95% CI) | Realistic FPR | Realistic F1 | Wiki Deep Path |
| :--- | ---: | ---: | ---: | ---: | :--- | ---: | :--- | ---: | ---: | ---: |
| `existing_url_v1_phiusiil` | 0.500 | 0.5508 | 0.4795 | 0.4257 | 1.0000 `[0.9916, 1.0000]` | 0.6115 | 1.0000 `[0.9874, 1.0000]` | 0.7895 | 0.6341 | 0.999983 |
| `phresh_hgb_v2_all31` | 0.630 | 0.8250 | 0.9330 | 0.9387 | 0.0686 `[0.0487, 0.0957]` | 0.1040 | 0.6933 `[0.6390, 0.7428]` | 0.2632 | 0.7586 | 0.003385 |
| **`phresh_hgb_v2_no_https`** | **0.600** | **0.8235** | **0.9305** | **0.9361** | **0.0841 `[0.0619, 0.1133]`** | **0.1059** | **0.7100 `[0.6563, 0.7584]`** | **0.2895** | **0.7458** | **0.0037** |
| `phresh_logreg_v2_balanced` | 0.780 | 0.7579 | 0.9190 | — | — | — | 0.6233 | 0.2632 | 0.6909 | 0.0682 |
| `phresh_rf_v2_balanced` | 0.610 | 0.7781 | 0.9056 | — | — | — | 0.6500 | 0.1316 | 0.7347 | 0.1234 |

**Pre-declared URL acceptance criteria (`phresh_hgb_v2_no_https`):**
- `realistic_fpr_drop_ge_30pp`: **PASS** (`78.95%` → `28.95%`, **−50.0 pp**)
- `openphish_recall_ge_0_70`: **PASS** (`0.7100`)
- `phresh_test_pr_auc_ge_0_85`: **PASS** (`0.9305`)
- `phresh_test_f1_ge_0_75`: **PASS** (`0.8235`)

`legit_deep_path` and `legit_digits_underscores` errors on `realistic-eval-v1.0.0` both dropped from **`100%` (8/8 FP)** to **`0%` (0/8 FP)**!

---

## 4. Message Model Results (Before vs After)

| Model | Val Thr | Combined Test F1 | Smishing Rec (95% CI) | Realistic F1 | Realistic FPR | Modern Phish Err | Transactional Err | Brier (Realistic) |
| :--- | ---: | ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| `existing_msg_v1_uci_only` | 0.500 | 0.9763 | 0.9608 `[0.8678, 0.9892]` | 0.5116 | 0.3750 | 0.8750 | 0.7500 | 0.3786 |
| `combined_word_linear_svc` | 0.710 | 0.9592 | 0.9804 `[0.8970, 0.9965]` | 0.5778 | 0.3750 | 0.5000 | 0.7500 | 0.2968 |
| `combined_char_word_linear_svc` | 0.700 | 0.9592 | 0.9804 `[0.8970, 0.9965]` | 0.5778 | 0.3750 | 0.5000 | 0.7500 | 0.2979 |
| `combined_char_word_logreg` | 0.610 | 0.9519 | 0.9608 `[0.8678, 0.9892]` | 0.5778 | 0.3750 | 0.5000 | 0.7500 | 0.2603 |

**Pre-declared message acceptance criteria:**
- `held_out_smishing_recall_ge_0_75`: **PASS** (`0.9804`, `50/51`)
- `realistic_f1_gain_ge_0_10`: **FAIL** (`0.5116` → `0.5778`, gain **`+0.0662` < `+0.10`**)

Because `84.6%` of Mendeley `Dataset_5971` overlaps with 2011 UCI SMS Spam, combining it reduced modern phishing FN error from `87.5%` → `50.0%` and improved calibration, **but did not solve `legit_transactional` false positives (`75%`)**. `msg-v1.0.0` was **not** silently replaced.

---

## 5. Runtime Stability & Next Steps
- Existing `url-v1.0.0` and `msg-v1.0.0` runtime artifacts, `APPROVED_MODEL_TYPES`, SHA-256 verification, hybrid scoring constants/floors, and API contracts remain completely intact and verified in CI.
- **Recommended next step before promoting `url-v2.0.0` to runtime:** scale PhreshPhish training beyond the 1,000-row starter shards (e.g., streaming URL-only metadata across multiple shards), address `legit_query_heavy` false positives (`87.5%` in starter-shard `phresh_hgb_v2_no_https`), add an approved `url-v2.0.0` model spec in `registry.py` with independent SHA-256 pins, and acquire a dedicated modern benign transactional SMS corpus for the message classifier.

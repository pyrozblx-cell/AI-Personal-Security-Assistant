# Module 12 — Modern SMS Reliability & False-Positive Reduction Report

**CI Evidence:** GitHub Actions run [`51976181470`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/51976181470) (Ubuntu, Python 3.12, `tests=350, skipped=0, failures=0, errors=0`, Ruff clean, secrets scan `90` tracked files OK, Docker non-root/read-only smoke test passed).

---

## 1. Root Causes Identified
- Existing `msg-v1.0.0` was trained solely on the **2011 UCI SMS Spam Collection** (English, mostly commercial UK shortcode spam).
- Its top averaged `LinearSVC` weights were `__num__` (`+4.2872`), `__url__` (`+1.9440`), and `__money__` (`+1.7794`), causing severe false positives on legitimate modern transactional SMS (order IDs, bank receipts, flight gates, appointment times) and high false negatives on modern OTP/bank/delivery phishing lacking 2011 spam phrasing.
- Audit also discovered **84.6% overlap** (`4,933 / 5,831` dedup rows) between Mendeley `Dataset_5971` and UCI SMS Spam, **noisy URL-heuristic labels** on legitimate Practo/PVR receipts inside `sample_10k.csv`'s `is_phishing_original=True` rows, and **circular keyword relabeling** in `shaghayegh-hp/Smishing_Dataset` (therefore excluded!).

---

## 2. Dataset Sources, Licenses, SHA-256 Hashes & Cleaning
| Dataset | License | SHA-256 | Rows Used | Notes |
| :--- | :--- | :--- | ---: | :--- |
| [UCI SMS Spam Collection (#228)](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | CC BY 4.0 | `1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3` (archive) | `5,157` | Cleaned & deduplicated |
| [Mendeley SMS Phishing (`10.17632/f45bkkt8pr.1`)](https://data.mendeley.com/datasets/f45bkkt8pr) | CC BY 4.0 | `9bbf3188fdad81495d8e82825648b9b63b53fc86841a3d26c02629990b233cc3` (`Dataset_5971.zip`) | `898` new | `4,933` UCI overlaps removed; Mendeley `.py` scripts never executed |
| [HF `SMS-dataset-sample-10k`](https://huggingface.co/datasets/gandharvbakshi/SMS-dataset-sample-10k) | MIT | `e5133915120cac8adb2cb5baff0ec9c96658fab961d943c32e11d757d0f222d9` | `4,000` benign | `is_phishing_original=False` **ONLY** (noisy `True` labels excluded); `137` UCI overlaps removed |
| [IMC25 `Smishing-Dataset-IMC25`](https://github.com/reportsmishing/Smishing-Dataset-IMC25) | CC BY 4.0 | `1bbd1e9e82c3ea023112207b80da268a5c4a07d2353c2b0898360ab037fa9a64` | `4,000` English | From `15,429` deduplicated English real smishing reports; placeholders aligned with `preprocess_message` |
| `realistic-eval-v1.0.0` | MIT | `dd71d16a1d68e4ec8ea98147e14fe23453e53e98028632499eb8f1d783639964` | `42` messages | Never trained on; exact overlaps excluded |

**Combined dataset (`14,055` rows, template-grouped `StratifiedGroupKFold`, seed `42`, zero template leakage):**
- Train: `8,995` (`5,755` legit / `3,240` malicious)
- Validation: `2,249` (`1,439` legit / `810` malicious) — used exclusively for threshold tuning (`max_fpr=0.05`)
- Held-out test: `2,811` (`1,799` legit / `1,012` malicious; includes `63` Mendeley `smishing`, `780` HF benign transactional SMS, `4` later-dated IMC25 ISO-date rows ≥ `2022-02-10`)

---

## 3. Before-and-After Model Metrics (Ubuntu CI Run `51976181470`)

| Model | Val Thr | Test F1 (`n=2,811`) | Mendeley Smish Rec (`n=63`) | HF Txn FPR (`n=780`) | Realistic F1 (`n=42`) | Realistic Txn FPR (`n=8`) | Modern Phish FNR (`n=8`) | Brier (Real) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `existing_msg_v1_uci_only` | 0.500 | 0.6555 | 0.9524 | 0.7103 | 0.5116 | 0.7500 | 0.8750 | 0.3786 |
| `m12_word_logreg` | 0.510 | 0.9383 | 0.9683 | 0.0603 | 0.8519 | 0.6250 | 0.1250 | 0.1190 |
| `m12_word_linear_svc` | 0.580 | 0.9479 | 0.9683 | 0.0513 | 0.8571 | 0.2500 | 0.1250 | 0.1151 |
| `m12_char_word_logreg` | 0.510 | 0.9411 | 0.9683 | 0.0577 | 0.8846 | 0.3750 | 0.1250 | 0.1087 |
| **`m12_char_word_linear_svc`** | **0.530** | **0.9475** | **0.9683** | **0.0526** | **0.9020** | **0.2500** | **0.1250** | **0.1088** |
| `m12_char_word_linear_svc_no_mask_tokens` | 0.430 | 0.9416 | 0.9841 | 0.0628 | 0.8679 | 0.5000 | 0.0000 | 0.1202 |

**Detailed `m12_char_word_linear_svc` breakdown:**
- Combined unseen-template test: `PR-AUC=0.9854`, `ROC-AUC=0.9916`, `FPR=0.0278` (`[0.0211, 0.0365]`), `FNR=0.0553` (`[0.0429, 0.0712]`), `TN=1,749`, `FP=50`, `FN=56`, `TP=956`, `Brier=0.0318`.
- Realistic eval (`n=42`): `Precision=0.9200` (`[0.7503, 0.9778]`), `Recall=0.8846` (`[0.7102, 0.9600]`), `F1=0.9020`, `PR-AUC=0.9372`, `ROC-AUC=0.9159`, `FPR=0.1250`, `FNR=0.1154`, `TN=14`, `FP=2`, `FN=3`, `TP=23`, `Brier=0.1088`.
- Realistic per-category error rates: `legit_conversational` `0.00`, `legit_transactional` **`0.25`**, `scam_classic_spam` `0.00`, `scam_modern_phishing` **`0.125`**, `scam_spelling_variants` **`0.1667`**, `scam_unseen_template` **`0.1667`**.

---

## 4. Acceptance Criteria Results
| Model | Txn FPR Drop ≥ 30 pp | Modern Phish FNR < 0.50 | Smishing Rec ≥ 0.95 | Zero Template Leakage |
| :--- | :---: | :---: | :---: | :---: |
| `m12_word_logreg` | **FAIL** | PASS | PASS | PASS |
| `m12_word_linear_svc` | **PASS** | **PASS** | **PASS** | **PASS** |
| `m12_char_word_logreg` | **PASS** | **PASS** | **PASS** | **PASS** |
| **`m12_char_word_linear_svc`** | **PASS** | **PASS** | **PASS** | **PASS** |
| `m12_char_word_linear_svc_no_mask_tokens` | **FAIL** | PASS | PASS | PASS |

---

## 5. Remaining Limitations & Promotion Guidance
- **Source-shift risk:** Benign transactional examples originate heavily from Indian fintech SMS (`hf_sample_10k`, synthetic+labeled preview), while modern smishing examples come from global user-reported IMC25 data. Real-world validation on a single-region balanced inbox dataset is required before claiming production readiness.
- **Small temporal slice:** Only `4` held-out IMC25 test rows carried parseable ISO dates ≥ `2022-02-10` due to inconsistent raw date strings in IMC25.
- **Small realistic evaluation set:** `realistic-eval-v1.0.0` has `42` messages (`8` transactional, `8` modern phishing), giving wide Wilson 95% confidence intervals.
- **Runtime model safety:** Existing `msg-v1.0.0` runtime artifact, `APPROVED_MODEL_TYPES`, SHA-256 verification, and hybrid scoring contracts were **not** silently replaced; promoting `m12_char_word_linear_svc` as `msg-v2.0.0` should be done in an explicit promotion milestone with independent SHA-256 pinning and `registry.py` spec updates.

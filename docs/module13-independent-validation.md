# Module 13 — Independent Validation & Safe Message Model Promotion Report

**Decision:** **`KEEP_MSG_V1_PROMOTION_BLOCKED`**  
`msg-v1.0.0` (`b2f9b339d4c26ae97ba5fcbdc871484c2420bf77b6f9eec88900d363dc0c0502`) remains the runtime message model. `msg-v2.0.0` was **NOT** promoted because **0 of 5** candidate models passed the pre-declared independent validation gates.

**CI Verification Evidence:** GitHub Actions run [`52133437737`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/52133437737) (Ubuntu, Python 3.12, 5m 0s, `tests=358, skipped=0, failures=0, errors=0`, Ruff clean, `node --check frontend/app.js` clean, `SECRETS_AND_HYGIENE_OK (94 tracked files scanned)`, `Container UID=10001`, `DOCKER_SMOKE_TEST_OK`, `REAL_FRONTEND_RENDER_OK`, `E2E_LIVE_VALIDATION_OK`).

---

## 1. Forensic Audit of Module 12 Benign Dataset (`hf_sample_10k.csv`)

- **Source:** `gandharvbakshi/SMS-dataset-sample-10k` (MIT), SHA-256 `e5133915120cac8adb2cb5baff0ec9c96658fab961d943c32e11d757d0f222d9`.
- **Original label distribution (`10,000` rows):** `is_phishing_original=true`: `2,596` (already excluded in Module 12 due to noisy URL-heuristic labels on legitimate appointments/receipts); `is_phishing_original=false`: `7,404`.
- **`classification_status` inside the `7,404` benign rows:**
  - `auto_not_otp`: **`4,606` (62.21%)** — automated heuristic classification, not human-verified benign.
  - `synthetic`: **`1,632` (22.04%)** — explicitly synthetic/generated messages.
  - `success`: **`1,166` (15.75%)** (`1,064` ASCII-only after UCI overlap removal).
- **OTP / sender / geographic / PII audit (raw PII never printed or committed):**
  - `predicted_is_otp=true`: `2,626` (`35.5%`), across intents `BANK_OR_CARD_TXN_OTP` (`566`), `UPI_TXN_OR_PIN_OTP` (`348`), `FINANCIAL_LOGIN_OTP` (`345`), `KYC_OR_ESIGN_OTP` (`320`), `APP_ACCOUNT_CHANGE_OTP` (`300`), `APP_LOGIN_OTP` (`272`), `GENERIC_APP_ACTION_OTP` (`266`), `DELIVERY_OR_SERVICE_OTP` (`209`).
  - Sender header present: `1,625` (`626` Indian DLT headers); absent: `5,779` (`78.1%`, including `749` short no-sender messages ≤ 40 chars). Top single sender (redacted phone number) accounts for **`631`** rows.
  - Regional/script skew: **`3,554` (`48.00%`)** match Indian fintech/service terms; **`1,013` (`13.68%`)** are non-ASCII.
  - **PII contamination:** **`44`** benign rows contain raw email addresses (counts only; never logged/committed).
  - **Scam-lure regex matches in benign:** `3` rows.
- **Root evaluation flaw in Module 12:** Module 12's `5.26%` transactional FPR (`n=780`) came from a 20% holdout of the *same* `hf_sample_10k.csv` source used in training, while `hf_sample_10k` supplied only class `0` and `IMC25` supplied only class `1` (source identity ≈ class label confounding).

---

## 2. Independent Dataset Provenance & Excluded Candidates

### Used for Untouched Independent Validation
- **Zenodo `10.5281/zenodo.25485809`** (*Liutkevicius, Janaviciute, Morkevicius*, Kaunas University of Technology, published `2026-12-21`, **CC BY 4.0**), `mixed-smishing.csv` (`4,033,892` bytes, SHA-256 `9f644f15c860199e16ac1235b414537766a3ee27b26593499470f9db5849367a`).

| `objectID` Source | Origin | Label | Raw | Dedup | Txn KW | Non-ASCII | Train Norm Overlap | Train Group Overlap | Used in Eval? |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `amo` | UCI SMS Spam Collection (2011) | `ham` | 4,812 | 4,509 | 61 | 223 | 4,186 | 4,254 | **NO** |
| `mis` | Mendeley `Dataset_5971` (2022) | `ham` | 4,841 | 4,831 | 65 | 335 | 4,831 | 4,831 | **NO** |
| `exais` | ExAIS_SMS (FUNAAB Nigeria, 2015) | `ham` | 2,878 | 2,431 | 443 | 35 | 3 | 20 | **YES** (overlaps removed) |
| `audr` | Authors' 2026 EU carrier/billing ham | `ham` | 367 | 300 | 190 | 147 | 0 | 0 | **YES** |
| `sms_gateway` | IEEE S&P 2024 `SMS_Gateway` | `scam` | 12,927 | 7,427 | 4,140 | 3,601 | 0 | 14 | **YES** (overlaps removed) |

**Final untouched independent evaluation set (`10,124` rows, `34` overlapping rows removed, `0` norm/group leaks):**
- Ham (`2,711`): `2,411` `exais` (`443` transactional) + `300` `audr` (`190` transactional; `153` ASCII, `147` non-ASCII) → **`633` transactional ham total**.
- Scam (`7,413`): `sms_gateway` (`3,812` ASCII, `3,601` non-ASCII).
- Balanced evaluation subset: **`5,422`** rows (`2,711` ham / `2,711` scam, fixed seed `42`).
- Secondary check: `realistic-eval-v1.0.0` (`42` messages, SHA-256 `dd71d16a1d68e4ec8ea98147e14fe23453e53e98028632499eb8f1d783639964`).

### Audited & Excluded Datasets
- `junioralive/india-spam-sms-classification` (MIT, `spam_ham_india.csv`, `2,267` rows, SHA-256 `e6a28126d1c4ec9d805a10cd89f2de2bb63650532102e9f35ab05c909c3a79f3`): severe label noise — legitimate Airtel/Vi notices and a GoI **CERT-In** cybersecurity advisory (`https://www.csk.gov.in`) are labeled `spam` (`txn_ham=15` vs `txn_spam=274`).
- `notd5a/malicious-benign-sms-mms-dataset` (Hugging Face, `CC BY-NC-4.0` non-commercial): heavy AI-generated mix (`59,035` in v3), `8,956` truncated messages, `456` customer-service notices labeled `spam`, and `80` legitimate transactions flagged in its own audit.
- `Mendeley 10.17632/vmg875v4xs.1`: LLM-generated/synthetic balanced dataset (not independent real-world evidence).
- `shaghayegh-hp/Smishing_Dataset`: circular keyword-based relabeling.
- `gandharvbakshi/SMS-dataset-OTP-OTP_INTENT_Phishing`: gated (`HTTP 401`).

---

## 3. Pre-Declared Promotion Gates

All 7 checks must pass simultaneously:
1. `independent_smishing_recall >= 0.95` (`SMS_Gateway`, `n=7,413`).
2. `mendeley_smishing_recall >= 0.95` (held-out Mendeley `smishing`).
3. `independent_txn_fpr <= baseline_txn_fpr - 0.30` (≥ 30 pp drop vs `msg-v1.0.0` `0.7062`, i.e. ≤ `0.4062` on `n=633`).
4. `realistic_modern_phishing_fnr <= 0.25`.
5. `independent_balanced_brier <= 0.15`.
6. `realistic_brier <= 0.15`.
7. `zero_template_and_source_leakage == True`.

---

## 4. Measured Independent Evaluation Results (CI Run `52133437737`)

| Model | Thr | Bal F1 | Bal PR-AUC | Bal Brier | Ind Txn FPR (`n=633`) | ExAIS Txn FPR (`n=443`) | audr Txn FPR (`n=190`) | GW Smish Rec (`n=7,413`) | GW ASCII / Non-ASCII | Mendeley Rec | Real F1 | Real Mod FNR | Real Brier | Gates |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `existing_msg_v1_uci_only` | 0.500 | **0.7829** | 0.6288 | 0.2243 | **0.7062** | **0.6433** | **0.8526** | 0.8604 | 0.9213 / **0.7959** | 0.9524 | 0.5116 | 0.8750 | 0.3786 | BASE |
| `m12_char_word_linear_svc` | 0.530 | 0.7612 | 0.6998 | **0.2047** | 0.7820 | 0.6885 | 1.0000 | 0.8230 | 0.9499 / 0.6887 | 0.9683 | **0.9020** | 0.1250 | **0.1088** | **FAIL** |
| `m13_clean_no_synthetic_char_word_svc` | 0.410 | 0.7239 | 0.6506 | 0.2157 | 0.9226 | 0.8894 | 1.0000 | 0.8338 | 0.9617 / 0.6984 | 0.9828 | 0.8814 | 0.0000 | 0.1322 | **FAIL** |
| `m13_no_hf_char_word_svc` | 0.600 | 0.7299 | 0.6496 | 0.2511 | 0.9336 | 0.9052 | 1.0000 | 0.8480 | 0.9625 / 0.7267 | **1.0000** | 0.8772 | 0.0000 | 0.1566 | **FAIL** |
| `m13_no_hf_word_logreg` | 0.420 | 0.7404 | 0.6640 | 0.2242 | 0.9352 | 0.9074 | 1.0000 | **0.8759** | **0.9630** / 0.7837 | **1.0000** | 0.8621 | 0.0000 | 0.1678 | **FAIL** |
| `m13_clean_no_mask_char_word_svc` | 0.410 | 0.6533 | **0.7037** | 0.2299 | 0.9179 | 0.8826 | 1.0000 | 0.7023 | 0.9449 / 0.4454 | 0.9828 | 0.8421 | 0.0000 | 0.1494 | **FAIL** |

### Selected Wilson 95% Confidence Intervals
- **`existing_msg_v1_uci_only`:** `ind_txn_fpr` `[0.6695, 0.7403]`, `sms_gateway` recall `[0.8523, 0.8681]`, `bal_fpr` `[0.3265, 0.3622]`, `bal_fnr` `[0.1230, 0.1488]`.
- **`m12_char_word_linear_svc`:** `ind_txn_fpr` `[0.7482, 0.8124]`, `sms_gateway` recall `[0.8142, 0.8315]`, `audr_txn_ham` FPR `[0.9802, 1.0000]`, `sms_gateway_non_ascii` recall `[0.6734, 0.7036]`.
- **`m13_no_hf_word_logreg`:** `ind_txn_fpr` `[0.9133, 0.9519]`, `sms_gateway` recall `[0.8682, 0.8832]`, `sms_gateway_ascii` recall `[0.9565, 0.9686]`, `mendeley` recall `[0.9273, 1.0000]`.

### Gate-by-Gate Failure Summary
- **Every candidate (5/5) failed:** `independent_smishing_recall >= 0.95`, `independent_txn_fpr_drop >= 30pp`, and `independent_balanced_brier <= 0.15`.
- **`m13_no_hf_*` (2/5) also failed:** `realistic_brier <= 0.15` (`0.1566` and `0.1678`).
- **All 5 candidates passed:** `mendeley_smishing_recall >= 0.95`, `realistic_modern_phishing_fnr <= 0.25`, and `zero_template_and_source_leakage`.

---

## 5. Why Promotion Is Blocked & What Is Needed Next

1. **Lack of real, non-synthetic legitimate transactional training data:** Removing `hf_sample_10k` leaves almost exclusively conversational 2011 ham (`<1.5%` transactional terms) paired against modern transactional-lure smishing (`IMC25`). Every candidate therefore classifies legitimate bank, balance, and carrier billing alerts as scams (`78.2%–93.5%` transactional FPR; **`100%`** on 2026 European `audr` billing ham).
2. **Non-ASCII / Unicode evasion collapse:** Adding `char_wb` n-grams and dropping `__num__`/`__url__`/`__money__` masking degraded recall on non-ASCII `SMS_Gateway` smishing (`0.7959` on `msg-v1.0.0` down to `0.6887` on `m12_char_word_linear_svc` and `0.4454` on `m13_clean_no_mask_char_word_svc`).
3. **Miscalibration under domain shift:** Balanced Brier scores stayed between `0.2047` and `0.2511` (above the `0.15` ceiling).
4. **Runtime safety preserved:** `msg-v1.0.0`, `APPROVED_MODEL_TYPES`, SHA-256 verification, hybrid scoring invariants, heuristics, and critical risk floors remain completely unchanged.

**Recommended path before retrying `msg-v2.0.0` promotion:**
- Acquire a genuinely human-collected, properly licensed (non-synthetic), multi-region legitimate transactional SMS corpus matched in domain and script to modern smishing.
- Add safe Unicode/confusable normalization before TF-IDF vectorization so homoglyph-obfuscated smishing does not collapse recall.
- Re-run the same untouched independent benchmark (`Zenodo 25485809` held out) plus a separate multi-region balanced inbox test before promoting.

---

## 6. Known Limitations & Risks
- `existing msg-v1.0.0` itself still shows **`70.62%` FPR on independent transactional ham** and **`87.50%` FNR on `realistic-eval-v1.0.0` modern phishing**; it is kept strictly because none of the tested replacements outperformed it safely across the independent gates (keeping the existing audited artifact avoids silently shipping regressions).
- `audr` (`n=300`) mixes English and European/Lithuanian diacritic carrier notices, and `exais` (`n=2,411`) originates from 2015 Nigeria; neither alone represents a universal global inbox.
- Local Windows Application Control still blocks compiled `scikit-learn` DLLs; all full ML evaluations and zero-skip pytest runs were executed on Ubuntu/Python 3.12 GitHub Actions.
- **Not production-ready** for autonomous fraud decisions; retain rule-based heuristics, critical floors, and human-readable disclaimers.

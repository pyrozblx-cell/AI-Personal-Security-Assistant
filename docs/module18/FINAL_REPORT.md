# Module 18 — Final Report (Detection Reliability Research & Evaluation)

**Repository:** `pyrozblx-cell/AI-Personal-Security-Assistant`
**Branch:** `main`
**Existing Release Tag (Unchanged):** `v0.1.0` → `182f84e5a451eb21d3a7f10a8817cda9f42a8c0c`
**Model Promotion Decision:** **`MODEL_PROMOTION_BLOCKED`**
**Active Runtime Models:** `url-v1.0.0`, **`msg-v1.0.0`** (defaults remain `ENABLE_ML=false`, `ENABLE_THREAT_INTEL=false`, `ENABLE_AUTH=false`)

---

## 1. Module 17 Administrative Closure
- Updated `docs/module17/FINAL_REPORT.md`, `docs/module17/PARTICIPANT_TEST_RECORD.md`, and `README.md` to status:
  **`ENGINEERING COMPLETE — HUMAN VALIDATION WAIVED / NOT CONDUCTED`**.
- Three informal tester reports remain marked `PENDING_VERIFICATION` and are **not** counted as eligible participants. No participant records were fabricated.

## 2. Verified Baseline (CI Run `52151254480`)
- **`existing_msg_v1_uci_only` (`msg-v1.0.0`, thr=`0.500`):**
  - Zenodo `25485809` balanced (`n=5,422`): `F1=0.7829`, `PR-AUC=0.6288`, `ROC-AUC=0.7234`, `Brier=0.2243`, `TPR@5%FPR=0.0063`, `FPR@95%TPR=0.4087`.
  - Independent transactional ham (`n=633`): **`FPR=0.7062` (`70.6%`)** (`audr`: `0.8526`, `exais`: `0.6433`).
  - `realistic-eval-v1.0.0` (`n=42`): `F1=0.5116`, **modern phishing `FNR=0.8750` (`87.5%`)**.
- Full breakdown: [BASELINE_AUDIT.md](BASELINE_AUDIT.md).

## 3. Confirmed Failure Causes
1. Source-identity confounding (`hf_sample_10k` class `0` vs `IMC25` class `1`).
2. Historical-vs-modern distribution shift (2011 UK SMS spam vs modern OTP/bank/delivery lures).
3. Over-reliance on `__num__`, `__url__`, and `__money__` token weights.
4. High real-world obfuscation prevalence in `SMS_Gateway` (`23.9%` mixed-script, `20.6%` targeted homoglyphs, `0.0%` false triggers on ham).
5. Out-of-distribution miscalibration (`Brier >= 0.1822` vs `<= 0.15` ceiling).
6. UCI PhiUSIIL URL homepage shortcut (mitigated at runtime by `ML_STANDALONE_CAP=48`).
- Full breakdown: [FAILURE_ANALYSIS.md](FAILURE_ANALYSIS.md).

## 4. Dataset Quality & Licensing
- All 9 provenance files and SHA-256 hashes verified against run `52151254480` ([DATASET_AUDIT.md](DATASET_AUDIT.md)).
- 5 noisy, synthetic, non-commercial, or gated external datasets audited and excluded.

## 5. Experimental & Independent Evaluation Results
- 9 reproducible candidates + `msg-v1.0.0` evaluated on identical untouched holdouts with zero leakage (`norm=0`, `group=0`, `source=0`) ([EVALUATION_PROTOCOL.md](EVALUATION_PROTOCOL.md), [EXPERIMENT_LOG.md](EXPERIMENT_LOG.md)).
- Best ranking/calibration: `m14_word_logreg_compact_E` (`PR-AUC=0.7599`, `Brier=0.1822`, `GW ASCII=0.9554`, `Ind Txn FPR=0.7425`).
- Best `realistic-eval`: `m14_svc_E_full` (`F1=0.9231`, `Real Mod FNR=0.0000`, `Real Brier=0.1041`).
- **0 of 9 candidates passed** the 3 blocking independent gates (`ind_smish_recall >= 0.95`, `ind_txn_fpr <= 0.4062`, `ind_bal_brier <= 0.15`).

## 6. Promotion Decision & Runtime Changes
- **Decision:** **`MODEL_PROMOTION_BLOCKED`**.
- **Runtime changes:** **None.** `msg-v1.0.0`, `url-v1.0.0`, scoring thresholds, `APPROVED_MODEL_TYPES`, SHA-256 pinning, CSP, and `ENABLE_ML=false` defaults remain unchanged.

## 7. Independent Adversarial Suite, Security & Performance
- Added `backend/tests/test_module18_reliability.py` covering lookalike brands, Cyrillic homoglyphs, shorteners, zero-width/Unicode obfuscation idempotency, OTP/urgency lures, legitimate delivery/banking/security notifications, multi-URL truncation, Vietnamese text, malformed URLs, unusually long inputs (`~7.5k` chars `< 2,000 ms` offline CPU), and zero canary leakage in logs.

## 8. Outstanding Limitations & Exact Next Milestone
- **Primary blocker:** no human-collected, non-synthetic, properly licensed, multi-region legitimate transactional SMS corpus matched to modern smishing scripts/regions.
- **No production certification** and **no public deployment**.
- **Exact next milestone (Module 19):** acquire and independently audit a properly licensed, non-synthetic multi-region legitimate transactional SMS corpus, run controlled balanced training against the immutable Module 18 gates, and pin an immutable release build artifact before considering promotion.

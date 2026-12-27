# Module 14 — Final Engineering Report

**Decision:** **`MODEL_PROMOTION_BLOCKED`** (`MODULE14_COMPLETE_MODEL_PROMOTION_BLOCKED`)  
**Active runtime model:** `msg-v1.0.0` (CI run `52139098903` artifact SHA-256 `24ff4e44813db152a0ed2075a7633f1ff5357627d5352e6ced8ae71a5836144d`; unchanged runtime spec & allowlists).

## Summary of Achievements
1. Implemented isolated, idempotent, pure-Python Unicode/homoglyph preprocessing (`backend/app/ml/unicode_norm.py`) covering modes `A_original` through `E_full`, mixed-script detection, targeted confusable folding, zero-width/control stripping, pre-NFKC stacked combining-mark collapsing, unusual whitespace folding, and safe token-level leetspeak normalization.
2. Verified real-world obfuscation prevalence on untouched IEEE S&P 2024 `SMS_Gateway` smishing: **`1,774 / 7,413` (`23.9%`) mixed-script** and **`1,529 / 7,413` (`20.6%`) targeted Cyrillic/Greek homoglyphs** with **`0 / 2,711` (`0.0%`) false triggers** on legitimate ham.
3. Ran 9 reproducible candidate models + `msg-v1.0.0` baseline (including explicit Unicode obfuscation-feature candidate `m14_word_char_obf_signals_logreg_E`) with hardened row reconciliation (`25,852 → 25,825`), dynamic norm/group/source leakage checks (all `0`), canonical Mendeley holdout (`n=63`), threshold-matched metrics (`TPR@5%FPR`, `FPR@95%TPR`), and Wilson 95% CIs.
4. `m14_word_logreg_compact_E` improved balanced `PR-AUC` to **`0.7599`** (`+0.1311` vs `msg-v1.0.0` `0.6288`) and balanced Brier to **`0.1822`** (`-0.0421`), and `m14_svc_E_full` achieved **`0.9231`** `realistic-eval` F1 (`0.0000` modern phishing FNR).
5. Enforced strict promotion gates without weakening any threshold: **0 of 9 candidates passed** `independent_smishing_recall >= 0.95`, `independent_txn_fpr <= 0.4062`, and `independent_balanced_brier <= 0.15`.
6. Passed full CI verification on run [`52139098903`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/52139098903): **`429` passed, `0` failed, `0` skipped**, Ruff clean, `node --check frontend/app.js` clean, `104` tracked files hygiene-clean, live ML E2E passed, Docker non-root/read-only smoke test passed.

## Why Promotion Remains Blocked
1. **No non-synthetic, multi-region legitimate transactional SMS corpus in training:** Removing `hf_sample_10k` drops modern transactional ham almost completely; keeping it leaves source-identity confounding (`hf_sample_10k` class `0` vs `IMC25` class `1`), causing `74.25%–83.41%` FPR on independent transactional ham (`100%` on 2026 EU `audr` billing alerts).
2. **Non-ASCII smishing recall gap & obfuscation-feature negative result:** Even with `E_full`, `SMS_Gateway` non-ASCII recall remained `0.6901–0.6920` (vs `0.7959` on `msg-v1.0.0`), and directly adding 6 raw obfuscation features (`m14_word_char_obf_signals_logreg_E`) lowered balanced `PR-AUC` to `0.6643` and non-ASCII recall to `0.6654` under domain shift.
3. **Out-of-distribution calibration:** Best balanced Brier (`0.1822`) still exceeds the `0.15` ceiling.

## Recommended Next Steps
- Acquire a properly licensed, human-collected, non-synthetic, multi-region legitimate transactional SMS corpus matching modern smishing scripts and regions.
- Keep mixed-script / homoglyph flags as deterministic explainable heuristic signals unless training data carries realistic balanced obfuscation prevalence.
- Note on artifact reproducibility: `msg-v1.0.0` is freshly retrained inside each Ubuntu CI run, so its `.skops` archive SHA-256 differs across runs due to archive/metadata timestamps (`24ff4e44...` in `52139098903`, `b6410dfb...` in `52137137938`, `791e9fc6...` in `52134985307`, `b2f9b339...` in `52133437737`). Pin promoted production artifacts once from an immutable release build.
- Legacy scripts (`train_message.py`, `evaluate_reliability.py`, `module11_experiments.py`, `module12_sms_experiments.py`) still use deprecated `LogisticRegression(C=...)` and should be migrated to `alpha=1/C`.

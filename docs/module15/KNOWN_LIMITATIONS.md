# Module 15 — Known Limitations

> **Notice:** This application is an **educational prototype**. It is **not certified for production fraud detection or autonomous security decisions**. A low score never guarantees safety; a high score never proves fraud.

## Retained Runtime SMS Model (`msg-v1.0.0`) — Measured Limits (Modules 13–14)
On the untouched independent Zenodo `10.5281/zenodo.25485809` evaluation set (`10,124` rows: `2,711` ham / `7,413` scam; balanced subset `5,422`) and `realistic-eval-v1.0.0` (`42` messages), CI runs `52133437737` / `52139098903` / `52140784246` measured:

- **Independent transactional ham FPR (`n=633`):** **`70.62%`** (`exais_txn`: `64.33%`, `audr_txn`: `85.26%`).
- **`realistic-eval-v1.0.0` modern phishing FNR (`n=8`):** **`87.50%`**.
- **Balanced F1:** `0.7829` · **Balanced PR-AUC:** `0.6288` · **Balanced Brier:** `0.2243` · **`TPR@5%FPR`:** `0.0063`.
- **`SMS_Gateway` recall (`n=7,413`):** `86.04%` (ASCII `92.13%`, non-ASCII `79.59%`).

## Why Module 14 Candidates Remain Blocked (`MODEL_PROMOTION_BLOCKED`)
All 9 experimental candidates failed 3 of 7 pre-declared promotion gates:
1. `independent_smishing_recall >= 0.95` (best `0.8265` on `m14_word_logreg_compact_E`).
2. `independent_txn_fpr <= 0.4062` (best `0.7425`, worse than baseline `0.7062`; `audr_txn` `100%` FP).
3. `independent_balanced_brier <= 0.15` (best `0.1822` on `m14_word_logreg_compact_E`).

## Dataset, Model & Operational Limitations
- **Training data gap:** No properly licensed, human-collected, non-synthetic, multi-region legitimate transactional SMS corpus matches the scripts and regions of modern smishing.
- **Source-identity confounding:** Even inside Zenodo `25485809`, ham (`exais` 2015 Nigeria, `audr` 2026 EU/Lithuania) and scam (`sms_gateway` IEEE S&P 2024) come from different sources, regions, and eras.
- **Non-ASCII / homoglyph gap:** `23.9%` (`1,774/7,413`) of `SMS_Gateway` scams are mixed-script and `20.6%` (`1,529/7,413`) contain Cyrillic/Greek homoglyphs. Adding raw obfuscation features directly to `LogReg(E_full)` degraded OOD `PR-AUC` (`0.6643`) and non-ASCII recall (`0.6654`).
- **Build-time SHA-256 variance:** Ubuntu CI freshly retrains `msg-v1.0.0` per run, so `.skops` archive SHA-256 varies with build/metadata timestamps across runs. Production deployments should pin an immutable release-built artifact once.
- **Windows environment:** Windows Application Control blocks compiled `scikit-learn` DLLs locally; full ML tests run on Ubuntu GitHub Actions.
- **No active blocking / no live URL fetching:** The app analyzes text offline and never verifies live site content, redirects, or sender telecom identity.

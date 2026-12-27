# Module 18 — Failure Analysis (Confirmed Causes vs. Hypotheses)

All confirmed causes below are backed by verified evaluation artifacts from GitHub Actions run [`52151254480`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/52151254480) and Modules 6–14 audits.

## Confirmed Causes (Evidence-Backed)

| # | Dimension | Finding | Evidence |
| :--- | :--- | :--- | :--- |
| 1 | **Source-specific shortcuts (source ≈ label confounding)** | `hf_sample_10k` supplies **only class `0`**, while `IMC25` supplies **only class `1`**. Models learn source/region style instead of scam intent. | Removing `hf_sample_10k` drove `audr` (2026 EU billing ham) FPR to **`100%`** across every Module 13/14 candidate (`0.8526` on `msg-v1.0.0`). |
| 2 | **Historical-vs-modern distribution shift** | `msg-v1.0.0` was trained on 2011 UK SMS spam lacking modern OTP/bank/delivery phishing phrasing. | `realistic-eval-v1.0.0` modern phishing **`FNR = 0.8750` (`87.5%`)**. |
| 3 | **Token-masking & keyword over-reliance** | Top `msg-v1.0.0` learned weights were `__num__` (`+4.2872`), `__url__` (`+1.9440`), and `__money__` (`+1.7794`), which occur routinely in legitimate bank/order/delivery SMS. | **`70.6%` FPR** on independent transactional ham (`n=633`). |
| 4 | **Non-ASCII / homoglyph obfuscation prevalence** | Real-world `SMS_Gateway` smishing (`n=7,413`) heavily uses mixed-script and Cyrillic/Greek homoglyphs. | **`1,774 / 7,413` (`23.9%`) mixed-script** and **`1,529 / 7,413` (`20.6%`) targeted homoglyphs** with **`0 / 2,711` (`0.0%`) false triggers** on ham. |
| 5 | **Duplicate & template overlap across legacy corpora** | Mendeley `Dataset_5971` overlaps the 2011 UCI dataset by ~`84.6%`; `34` overlapping rows also occurred against Zenodo `exais`/`sms_gateway`. | Removed before independent evaluation (`norm_overlap_count=0`, `group_overlap_count=0`, `source_overlap_count=0`). |
| 6 | **Miscalibration under domain shift** | Best balanced Brier score across all Module 14 candidates remained `0.1822` (baseline `0.2243`). | Exceeds the pre-declared `<= 0.15` ceiling. |
| 7 | **URL dataset homepage shortcut (PhiUSIIL)** | In UCI PhiUSIIL, 100% of legitimate URLs use `https://` with `path_length == 0` and no query string. | Adding a single trailing slash to `https://www.wikipedia.org` raised raw `url-v1.0.0` output from `0.0031` to `0.99998`. Mitigated at runtime by `ML_STANDALONE_CAP=48`. |
| 8 | **Leetspeak / control-char presence in modern SMS** | `E_full` telemetry folded `3,379` scam texts (`5,141` tokens) and `976` ham texts (`1,823` tokens) for leetspeak patterns. | Shows token-level leetspeak normalization alone does not solve domain shift (`m14_svc_E_full` non-ASCII recall `0.6912` vs `0.7959` on `msg-v1.0.0`). |

## Unconfirmed Hypotheses (Require Future Controlled Data)
1. **Sender-header availability:** `hf_sample_10k` contains sender headers for only `21.9%` of benign rows (incl. `626` Indian DLT headers); sender metadata is unavailable in text-only paste analysis, so its causal value cannot be assumed for runtime inference.
2. **Geographic/language balance:** Multi-region non-English ham matched to `SMS_Gateway` scripts is currently absent from training; whether adding balanced multilingual ham closes the `0.69` vs `0.95` non-ASCII recall gap remains untested.
3. **Threshold-only retuning:** Operating-point curves show `TPR@5%FPR` is only `0.0063` (baseline) to `0.1125` (`m14_svc_E_full`), proving **threshold tuning alone cannot fix ranking separation**.
4. **URL presence/extraction impact on ML:** Because `preprocess_message()` masks URLs to `__url__`, embedded URL semantics are invisible to the message model; keeping URL heuristic/ML evaluation separate prevents false fusion.

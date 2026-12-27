# Module 14 — Unicode & Homoglyph Evaluation

Implementation: `backend/app/ml/unicode_norm.py` (isolated from runtime `preprocess_message()`).

## Implemented Transformations & Modes
Every call returns `NormalizedTextResult`, keeping `original_text` unchanged alongside `normalized_text`, `applied_transforms`, `detected_scripts`, `is_mixed_script`, `has_confusable_substitution`, `removed_zero_width_count`, `removed_control_count`, and `leetspeak_tokens_folded`. All 5 modes are strictly idempotent.

| Mode | Transformations Applied |
| :--- | :--- |
| `A_original` | None (baseline; malformed lone surrogates replaced only if invalid UTF-8). |
| `B_nfkc` | Unicode `NFKC` normalization only. |
| `C_nfkc_zw` | `B_nfkc` + zero-width/invisible stripping + unusual whitespace normalization + whitespace collapse. |
| `D_nfkc_zw_confusables` | `C_nfkc_zw` + targeted Cyrillic/Greek → Latin confusable folding strictly on mixed-script tokens containing Latin. |
| `E_full` | `D_nfkc_zw_confusables` + non-destructive pre-NFKC combining-mark cluster telemetry (flags `>=4` consecutive `Mn` marks on Latin bases or `>=6` on non-Latin bases without deleting any characters) + C0/C1 control-char stripping + safe token-level leetspeak folding (skips pure numbers, OTPs, amounts, URLs, emails, and short codes like `AB1234` / `5G`). |

## Telemetry on Untouched Zenodo `25485809` Independent Set (CI Run `52137137938`)

| Mode | Subset | `n` | Changed Texts | Mixed-Script Texts | Confusable Hits | Control Chars Removed | Leetspeak Tokens Folded |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `A_original` | Independent ham | 2,711 | 0 (0.00%) | 0 | 0 | 0 | 0 |
| `A_original` | `SMS_Gateway` scam | 7,413 | 0 (0.00%) | 1,774 | 0 | 0 | 0 |
| `B_nfkc` | Independent ham | 2,711 | 4 (0.15%) | 0 | 0 | 0 | 0 |
| `B_nfkc` | `SMS_Gateway` scam | 7,413 | 574 (7.74%) | 1,774 | 0 | 0 | 0 |
| `C_nfkc_zw` | Independent ham | 2,711 | 1,071 (39.51%) | 0 | 0 | 0 | 0 |
| `C_nfkc_zw` | `SMS_Gateway` scam | 7,413 | 2,164 (29.19%) | 1,774 | 0 | 0 | 0 |
| `D_nfkc_zw_confusables` | Independent ham | 2,711 | 1,071 (39.51%) | 0 | 0 | 0 | 0 |
| `D_nfkc_zw_confusables` | `SMS_Gateway` scam | 7,413 | 3,380 (45.60%) | 1,774 | **1,529** | 0 | 0 |
| `E_full` | Independent ham | 2,711 | 1,660 (61.23%) | 0 | 0 | 264 | 1,823 |
| `E_full` | `SMS_Gateway` scam | 7,413 | 4,892 (65.99%) | 1,774 | **1,529** | 51 | 5,141 |

Zero zero-width characters appeared in this Zenodo snapshot, while **23.9% (`1,774 / 7,413`)** of `SMS_Gateway` scams were mixed-script and **20.6% (`1,529 / 7,413`)** contained targeted Cyrillic/Greek homoglyph substitutions — with **0 false triggers (`0 / 2,711`)** on legitimate ham.

## Ablation Impact (`char+word LinearSVC`, Identical Splits)

| Model | Mode | Thr | Bal F1 | Bal PR-AUC | Bal Brier | TPR@5%FPR | Ind Txn FPR | GW ASCII / Non-ASCII Rec | Real F1 | Real Mod FNR |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `m14_svc_A_original` | `A_original` | 0.530 | 0.7612 | 0.6998 | 0.2047 | 0.1110 | 0.7820 | 0.9499 / 0.6887 | 0.9020 | 0.1250 |
| `m14_svc_B_nfkc` | `B_nfkc` | 0.530 | 0.7612 | 0.7001 | 0.2046 | 0.1114 | 0.7820 | 0.9499 / 0.6887 | 0.9020 | 0.1250 |
| `m14_svc_C_nfkc_zw` | `C_nfkc_zw` | 0.500 | 0.7586 | 0.7001 | 0.2045 | 0.1110 | 0.7994 | 0.9520 / 0.6909 | 0.9020 | 0.1250 |
| `m14_svc_D_nfkc_zw_confusables` | `D_nfkc_zw_confusables` | 0.530 | 0.7612 | 0.7001 | 0.2046 | 0.1110 | 0.7820 | 0.9499 / 0.6887 | 0.9020 | 0.1250 |
| `m14_svc_E_full` | `E_full` | 0.480 | 0.7581 | **0.7152** | **0.1994** | **0.1125** | 0.7836 | **0.9525 / 0.6912** | **0.9231** | **0.0000** |

## Key Engineering Finding
- `E_full` improved ranking (`PR-AUC +0.0149` in run `52139098903`: `0.6998 → 0.7147`), calibration (`Brier -0.0050`: `0.2047 → 0.1997`), `realistic-eval` F1 (`+0.0211`), and eliminated `realistic-eval` modern phishing misses (`FNR 0.1250 → 0.0000`).
- **Non-destructive combining-mark handling:** Replaced destructive `_collapse_stacked_combining_marks(max_consecutive=1)` with script-aware cluster telemetry (`_inspect_combining_mark_clusters`). Legitimate multi-mark sequences in Vietnamese (`Tiếng Việt`, `ờ ạ`), Arabic (shadda + fatha), Devanagari (nukta + matra + anusvara), and decomposed Latin (`école`) are preserved completely while Zalgo-style excessive runs (`>=4` on Latin, `>=6` on non-Latin) are flagged via `suspicious_combining_mark_clusters` and `max_combining_mark_run`.
- Feeding 6 obfuscation cue features directly into `m14_word_char_obf_signals_logreg_E` *hurt* OOD metrics (`PR-AUC 0.6643`, `GW non_ascii 0.6654`), showing that explicit obfuscation scoring should be kept deterministic/explainable (or calibrated with matching training prevalence) rather than mixed blindly into linear TF-IDF weights.

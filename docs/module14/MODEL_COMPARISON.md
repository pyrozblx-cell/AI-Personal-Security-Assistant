# Module 14 — Model Comparison & Promotion Gate Results

Source: GitHub Actions run [`52139098903`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/52139098903) (`module14-report/module14_report.json`). All candidates share the exact same grouped splits (`RANDOM_SEED=42`), canonical Mendeley holdout (`n=63`), untouched Zenodo independent evaluation set (`10,124` full / `5,422` balanced), and `realistic-eval-v1.0.0` (`n=42`).

## Side-by-Side Comparison

| Model | Mode | Thr | Bal F1 | Bal PR-AUC | Bal Brier | TPR@5%FPR | FPR@95%TPR | Ind Txn FPR | audr Txn | GW Rec | GW ASCII / Non-ASCII | Mendeley (`n=63`) | Real F1 | Real Mod FNR | Real Brier | Gates |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `existing_msg_v1_uci_only` | `A_original` | 0.500 | **0.7829** | 0.6288 | 0.2243 | 0.0063 | **0.4087** | **0.7062** | **0.8526** | **0.8604** | 0.9213 / **0.7959** | 0.9524 | 0.5116 | 0.8750 | 0.3786 | BASE |
| `m14_svc_A_original` | `A_original` | 0.530 | 0.7612 | 0.6998 | 0.2047 | 0.1110 | 0.5865 | 0.7820 | 1.0000 | 0.8230 | 0.9499 / 0.6887 | 0.9683 | 0.9020 | 0.1250 | 0.1088 | **FAIL** |
| `m14_svc_B_nfkc` | `B_nfkc` | 0.530 | 0.7612 | 0.7001 | 0.2046 | 0.1114 | 0.5872 | 0.7820 | 1.0000 | 0.8230 | 0.9499 / 0.6887 | 0.9683 | 0.9020 | 0.1250 | 0.1089 | **FAIL** |
| `m14_svc_C_nfkc_zw` | `C_nfkc_zw` | 0.500 | 0.7586 | 0.7001 | 0.2045 | 0.1110 | 0.5869 | 0.7994 | 1.0000 | 0.8252 | 0.9520 / 0.6909 | 0.9683 | 0.9020 | 0.1250 | 0.1089 | **FAIL** |
| `m14_svc_D_nfkc_zw_confusables` | `D_nfkc_zw_confusables` | 0.530 | 0.7612 | 0.7001 | 0.2046 | 0.1110 | 0.5872 | 0.7820 | 1.0000 | 0.8230 | 0.9499 / 0.6887 | 0.9683 | 0.9020 | 0.1250 | 0.1089 | **FAIL** |
| `m14_svc_E_full` | `E_full` | 0.480 | 0.7581 | 0.7147 | 0.1997 | **0.1125** | 0.5858 | 0.7836 | 1.0000 | 0.8256 | 0.9525 / 0.6912 | 0.9683 | **0.9231** | **0.0000** | **0.1040** | **FAIL** |
| `m14_char_only_svc_D` | `D_nfkc_zw_confusables` | 0.450 | 0.7570 | 0.6599 | 0.2227 | 0.0915 | 0.5389 | 0.8341 | 1.0000 | 0.8245 | 0.9496 / 0.6920 | 0.9683 | 0.9057 | **0.0000** | 0.1123 | **FAIL** |
| `m14_word_logreg_compact_E` | `E_full` | 0.480 | 0.7555 | **0.7599** | **0.1822** | 0.0985 | 0.6009 | 0.7425 | 1.0000 | 0.8265 | **0.9554** / 0.6901 | 0.9683 | 0.8727 | **0.0000** | 0.1101 | **FAIL** |
| `m14_word_char_logreg_D` | `D_nfkc_zw_confusables` | 0.510 | 0.7614 | 0.6926 | 0.1963 | 0.0930 | 0.5736 | 0.7457 | 1.0000 | 0.8231 | 0.9502 / 0.6887 | 0.9683 | 0.8846 | 0.1250 | 0.1087 | **FAIL** |
| `m14_word_char_obf_signals_logreg_E` | `E_full+obf_features` | 0.500 | 0.7482 | 0.6643 | 0.2177 | 0.1073 | 0.6404 | 0.7804 | 1.0000 | 0.8120 | 0.9504 / 0.6654 | 0.9683 | **0.9231** | **0.0000** | 0.1053 | **FAIL** |

## Promotion Gate Breakdown (All 9 Experimental Candidates)
- **Passed (4/7 gates on every candidate):**
  - `mendeley_smishing_recall >= 0.95` (`0.9683`)
  - `realistic_modern_phishing_fnr <= 0.25` (`0.0000–0.1250`)
  - `realistic_brier <= 0.15` (`0.1040–0.1123`)
  - `zero_template_and_source_leakage == True`
- **Failed (3/7 gates on every candidate):**
  - `independent_smishing_recall >= 0.95` (best `0.8265` on `m14_word_logreg_compact_E`)
  - `independent_txn_fpr <= 0.4062` (≥ 30 pp drop vs `0.7062` baseline; best `0.7425` — actually *worse* than baseline!)
  - `independent_balanced_brier <= 0.15` (best `0.1822` on `m14_word_logreg_compact_E`)

## Notable Findings
- `m14_word_logreg_compact_E` achieved the **best independent balanced PR-AUC (`0.7599`, `+0.1311` vs `msg-v1.0.0`)**, **best independent balanced Brier (`0.1822`)**, **highest ASCII `SMS_Gateway` recall (`0.9554`)**, and **lowest transactional FPR among candidates (`0.7425`)**.
- **Negative experimental result:** Adding 6 raw obfuscation indicator features (`m14_word_char_obf_signals_logreg_E`) *lowered* balanced PR-AUC (`0.6643`) and `GW non_ascii` recall (`0.6654`) because training corpora lacked matching homoglyph prevalence while `E_full` fired leetspeak/control cues frequently on ham (`1,823` leetspeak tokens, `264` control chars).

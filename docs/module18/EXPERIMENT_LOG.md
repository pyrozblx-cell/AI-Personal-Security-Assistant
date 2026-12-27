# Module 18 — Experiment Log (Verified Run `52151254480`)

All candidates below were trained on the identical internal splits (`train=8,995`, `val=2,249`, `test=2,811`) with thresholds chosen on validation only, and evaluated on the **identical untouched holdouts** (`Zenodo balanced n=5,422`, `Ind Txn ham n=633`, `SMS_Gateway n=7,413`, `Mendeley holdout n=63`, `realistic-eval-v1.0.0 n=42`). Zero leakage verified (`norm=0`, `group=0`, `source=0`).

## Controlled Candidate Comparison

| Model | Norm / Features | Thr | Bal F1 (`n=5,422`) | Bal PR-AUC | Bal Brier | `TPR@5%FPR` | `FPR@95%TPR` | Ind Txn FPR (`n=633`) | `audr` Txn (`n=190`) | GW Rec (`n=7,413`) | GW ASCII / Non-ASCII | Mendeley (`n=63`) | Real F1 (`n=42`) | Real Mod FNR | Real Brier | Gates |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| **`existing_msg_v1_uci_only`** | `A_original` | 0.500 | **0.7829** | 0.6288 | 0.2243 | 0.0063 | **0.4087** | **0.7062** | **0.8526** | **0.8604** | 0.9213 / **0.7959** | 0.9524 | 0.5116 | 0.8750 | 0.3786 | BASE |
| `m14_svc_A_original` | `A_original` | 0.530 | 0.7612 | 0.6998 | 0.2047 | 0.1110 | 0.5865 | 0.7820 | 1.0000 | 0.8230 | 0.9499 / 0.6887 | 0.9683 | 0.9020 | 0.1250 | 0.1088 | FAIL |
| `m14_svc_B_nfkc` | `B_nfkc` | 0.530 | 0.7612 | 0.7001 | 0.2046 | 0.1114 | 0.5872 | 0.7820 | 1.0000 | 0.8230 | 0.9499 / 0.6887 | 0.9683 | 0.9020 | 0.1250 | 0.1089 | FAIL |
| `m14_svc_C_nfkc_zw` | `C_nfkc_zw` | 0.500 | 0.7586 | 0.7001 | 0.2045 | 0.1110 | 0.5869 | 0.7994 | 1.0000 | 0.8252 | 0.9520 / 0.6909 | 0.9683 | 0.9020 | 0.1250 | 0.1089 | FAIL |
| `m14_svc_D_nfkc_zw_confusables` | `D_nfkc_zw_confusables` | 0.530 | 0.7612 | 0.7001 | 0.2046 | 0.1110 | 0.5872 | 0.7820 | 1.0000 | 0.8230 | 0.9499 / 0.6887 | 0.9683 | 0.9020 | 0.1250 | 0.1089 | FAIL |
| `m14_svc_E_full` | `E_full` | 0.480 | 0.7581 | 0.7152 | 0.1994 | **0.1125** | 0.5854 | 0.7836 | 1.0000 | 0.8256 | 0.9525 / 0.6912 | 0.9683 | **0.9231** | **0.0000** | **0.1041** | FAIL |
| `m14_char_only_svc_D` | `D_nfkc_zw_confusables` | 0.450 | 0.7570 | 0.6599 | 0.2227 | 0.0915 | 0.5389 | 0.8341 | 1.0000 | 0.8245 | 0.9496 / 0.6920 | 0.9683 | 0.9057 | **0.0000** | 0.1123 | FAIL |
| `m14_word_logreg_compact_E` | `E_full` | 0.480 | 0.7555 | **0.7599** | **0.1822** | 0.0985 | 0.6009 | 0.7425 | 1.0000 | 0.8265 | **0.9554** / 0.6901 | 0.9683 | 0.8727 | **0.0000** | 0.1101 | FAIL |
| `m14_word_char_logreg_D` | `D_nfkc_zw_confusables` | 0.510 | 0.7614 | 0.6926 | 0.1963 | 0.0930 | 0.5736 | 0.7457 | 1.0000 | 0.8231 | 0.9502 / 0.6887 | 0.9683 | 0.8846 | 0.1250 | 0.1087 | FAIL |
| `m14_word_char_obf_signals_logreg_E` | `E_full+obf_features` | 0.500 | 0.7481 | 0.6644 | 0.2177 | 0.1073 | 0.6411 | 0.7820 | 1.0000 | 0.8120 | 0.9504 / 0.6654 | 0.9683 | **0.9231** | **0.0000** | 0.1054 | FAIL |

## Key Experimental Takeaways
- **Best independent ranking & calibration:** `m14_word_logreg_compact_E` (`PR-AUC=0.7599`, `+0.1311` vs baseline; `Brier=0.1822`, `-0.0421` vs baseline; `GW ASCII=0.9554`).
- **Best small structural regression F1:** `m14_svc_E_full` (`Real F1=0.9231`, `Real Mod FNR=0.0000`, `Real Brier=0.1041`).
- **Negative result — raw obfuscation features:** `m14_word_char_obf_signals_logreg_E` dropped balanced `PR-AUC` (`0.6644` vs `0.7599`) and non-ASCII recall (`0.6654` vs `0.6901`), showing mixed-script/homoglyph signals are better kept as **deterministic explainable heuristics** until balanced training prevalence exists.
- **Why 0/9 candidates passed:** Every candidate failed the exact same 3 independent gates:
  1. `independent_smishing_recall >= 0.95` (best: `0.8265`).
  2. `independent_txn_fpr <= 0.4062` (best: `0.7425`; **`100%`** on 2026 EU `audr` billing ham).
  3. `independent_balanced_brier <= 0.15` (best: `0.1822`).
- **No new training shortcut attempted in Module 18:** Without a licensed, human-collected, non-synthetic multi-region transactional ham corpus, retraining additional linear/ensemble variants on the same confounded sources cannot validly clear those 3 gates.

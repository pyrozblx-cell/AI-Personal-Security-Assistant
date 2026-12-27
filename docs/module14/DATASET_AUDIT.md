# Module 14 — Dataset Quality & Leakage Audit

No new third-party datasets were ingested in Module 14; previously audited candidates (`junioralive/india-spam-sms-classification`, `notd5a/malicious-benign-sms-mms-dataset`, `Mendeley 10.17632/vmg875v4xs.1`, `shaghayegh-hp/Smishing_Dataset`) remain excluded due to label noise, AI-generated/non-commercial mix, synthetic origin, or circular keyword relabeling.

## Dataset Inventory & Known Limitations

| Dataset | License | SHA-256 | Role | Primary Limitation |
| :--- | :--- | :--- | :--- | :--- |
| UCI SMS Spam Collection (#228) | CC BY 4.0 | `1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3` (archive) | Training/val/test | 2011 UK commercial SMS; `<1.5%` transactional ham keywords. |
| Mendeley `Dataset_5971` | CC BY 4.0 | `9bbf3188fdad81495d8e82825648b9b63b53fc86841a3d26c02629990b233cc3` (archive) | Training + canonical `smishing` holdout (`n=63`) | 84.6% (`4,933/5,831`) overlaps UCI SMS Spam; only `898` unique new rows. |
| HF `SMS-dataset-sample-10k` | MIT | `e5133915120cac8adb2cb5baff0ec9c96658fab961d943c32e11d757d0f222d9` | Benign-only training slice (`4,000` sampled) | Benign `7,404` rows are `62.21%` `auto_not_otp`, `22.04%` `synthetic`, `15.75%` `success`; `48.0%` India terms; `44` raw email PII rows; `True` labels excluded due to noise. |
| IMC25 `Smishing-Dataset-IMC25` | CC BY 4.0 | `1bbd1e9e82c3ea023112207b80da268a5c4a07d2353c2b0898360ab037fa9a64` | Scam-only training slice (`4,000` sampled) | Class `1` only; creates source-identity confounding vs `hf_sample_10k` class `0`. |
| Zenodo `10.5281/zenodo.25485809` | CC BY 4.0 | `9f644f15c860199e16ac1235b414537766a3ee27b26593499470f9db5849367a` | Untouched independent eval (`10,124` rows) | `amo`/`mis` excluded; ham (`exais` 2015 Nigeria, `audr` 2026 EU/Lithuania) and scam (`sms_gateway` IEEE S&P 2024) still differ by source/region/era. |
| `realistic-eval-v1.0.0` | MIT | `dd71d16a1d68e4ec8ea98147e14fe23453e53e98028632499eb8f1d783639964` | Secondary eval (`42` messages) | Small sample (`n=8` transactional, `n=8` modern phishing) yields wide Wilson 95% CIs. |

## Row-Count Reconciliation & Splits (CI Run `52137137938`)
- **Training/val/test pool:** train `8,995`, val `2,249`, test `2,811`, canonical shared Mendeley `smishing` holdout `63`.
- **Zenodo `25485809` reconciliation:** `original_rows=25,852`, `excluded_by_reason={"invalid_label": 0, "missing_message": 0, "short_message_lt4": 27}`, `excluded_total=27`, `retained_rows=25,825`, `reconciled=true`.
- **Untouched independent evaluation set:** `10,124` rows (`2,711` ham / `7,413` scam; `34` overlapping rows removed); balanced subset `5,422` rows (`2,711` / `2,711`, seed `42`).

## Dynamic Leakage Verification (All Computed — Zero Hardcoded Booleans)
- `independent_eval`: `norm_overlap_count=0`, `group_overlap_count=0`, `zero_leakage=true`.
- `realistic_eval`: `norm_overlap_count=0`, `group_overlap_count=0`, `zero_leakage=true`.
- `internal_split` (train+val vs test): `norm_overlap_count=0`, `group_overlap_count=0`, `zero_leakage=true`.
- `source_level`: train `["hf_sample10k_benign", "imc25_english", "mendeley_2022_new", "uci_2011"]` vs eval `["audr", "exais", "sms_gateway"]`, `source_overlap=[]`, `zero_source_leakage=true`.
- `zero_leakage_computed=true`.

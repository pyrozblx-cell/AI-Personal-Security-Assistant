# Module 20 — Dataset Acquisition Log

All acquired files were saved strictly **outside Git** in session scratch storage (`<scratch>/m20-raw/`). Zero raw SMS records, phone numbers, email addresses, or OTPs were committed.

## Files Actually Downloaded & Hashed (2026-12-29)

| Source | File | Bytes | Rows / Contents | Actual SHA-256 |
| :--- | :--- | ---: | :--- | :--- |
| `Ranjit0034/finee-dataset` | `README.md` | `4,936` | Dataset card (`Apache-2.0`) | Metadata inspected |
| `Ranjit0034/finee-dataset` | `data/valid.jsonl` | `10,995,301` | `7,625` JSONL rows, keys `['messages']` only | `a329be93a893ab55464f0a89b04db2f8a98b17211e74c14cfedbc847a8f66667` |
| `Ranjit0034/finee-dataset` | `data/test.jsonl` | `11,004,726` | `7,627` JSONL rows, keys `['messages']` only | `5403a22572f448312f323078b131713df5ac6b7d8e7e061f511785026ed494f0` |
| `shariul-islam/bengali-sms-smishing-dataset` | `README.md` | `3,030` | Dataset card (`MIT`, `7,005` rows) | Metadata inspected |
| `zenodo.org/api/records/14607454` | `record.json` | `7,883` | `13` files listed (`cc-by-4.0`, `2025-01-07`) | Metadata inspected (`SMS_Fraud_Chichewa_Dataset_SM.xlsx` MD5 `f3199e0d0ac120cf128b714ee686caa4`) |

*(Note: `finee/train.jsonl` download was aborted after `valid.jsonl` and `test.jsonl` proved the dataset lacks any `source` or `is_synthetic` tag, making it impossible to separate real ICICI records from synthetic/Markov rows.)*

## Why Zero New Datasets Were Promoted to `ACCEPTED`
- No newly acquired public dataset simultaneously satisfies: (1) human-collected non-synthetic provenance separable per row, (2) verified single ISO 3166-1 alpha-2 region, (3) `>= 500` transactional legitimate SMS rows, and (4) explicit `CC BY 4.0`/`MIT`/`Apache-2.0` redistribution + commercial-use licensing.

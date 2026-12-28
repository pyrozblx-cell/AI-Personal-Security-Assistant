# Module 19 — Dataset Discovery

**Date:** `2026-12-28`
**Machine-readable registry:** `datasets/provenance/module19_registry.json` (`15` sources audited)

## Candidate Sources Discovered & Audited

| # | Dataset | Publisher / Platform | Region / Lang | License | Synthetic? | Access | Classification |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | UCI SMS Spam Collection (`#228`) | Almeida & Hidalgo (UCI) | UK / SG (`en`) | CC BY 4.0 | Human-collected | Acquired | `CONDITIONALLY_ACCEPTED` |
| 2 | Mendeley `Dataset_5971` | Mishra & Soni (Mendeley) | Mixed derived (`en`) | CC BY 4.0 | Human-collected | Acquired | `CONDITIONALLY_ACCEPTED` |
| 3 | IMC25 Smishing (English) | IMC25 Authors | Multi unverified (`en`) | CC BY 4.0 | Human-collected | Acquired | `CONDITIONALLY_ACCEPTED` |
| 4 | `gandharvbakshi/SMS-dataset-sample-10k` (benign) | Hugging Face | IN-dominant (`en`) | MIT | Mixed (`22%` synthetic, `62.2%` auto-labeled) | Acquired | `CONDITIONALLY_ACCEPTED` |
| 5 | Zenodo `10.5281/zenodo.25485809` (`mixed-smishing.csv`) | KTU / Zenodo | NG + EU (`en` + multi) | CC BY 4.0 | Human-collected | Acquired | `ACCEPTED` *(eval-only)* |
| 6 | Chichewa SMS Fraud (`10.5281/zenodo.14607454`) | Zenodo | MW (`ny`) | CC BY 4.0 | Human + translated | Not acquired | `CONDITIONALLY_ACCEPTED` |
| 7 | `shariul-islam/bengali-sms-smishing-dataset` | Hugging Face | BD (`bn`) | MIT | Undocumented | Not acquired | `CONDITIONALLY_ACCEPTED` |
| 8 | NUS SMS Corpus | NUS (Chen & Kan, 2013) | SG / CN (`en`/`zh`) | Citation-only (unclear redistribution) | Human-collected | Not acquired | `LICENSE_UNCLEAR` |
| 9 | Roman Urdu Phishing SMS (`10.5281/zenodo.21810885`) | Zenodo | PK (`ur-Latn`/`en`) | Custom/unverified | Undocumented | Not acquired | `LICENSE_UNCLEAR` |
| 10 | `ExAIS_SMS` standalone GitHub mirror | FUNAAB / GitHub | NG (`en`) | None in repo | Human-collected | Duplicate of `#5` | `LICENSE_UNCLEAR` |
| 11 | `junioralive/india-spam-sms-classification` | GitHub / Kaggle | IN (`en`) | MIT | Mixed | Audited M13 | `REJECTED` |
| 12 | `notd5a/malicious-benign-sms-mms-dataset` | Hugging Face | Mixed (`en`) | `CC BY-NC 4.0` | Heavy AI-generated | Audited M13 | `REJECTED` |
| 13 | Mendeley `10.17632/vmg875v4xs.1` | Mendeley Data | Synthetic (`en`) | CC BY 4.0 | LLM-generated | Audited M13 | `REJECTED` |
| 14 | `shaghayegh-hp/Smishing_Dataset` | GitHub | Undocumented (`en`) | Unclear | Derived | Audited M13 | `REJECTED` |
| 15 | `gandharvbakshi/SMS-dataset-OTP-OTP_INTENT_Phishing` | Hugging Face | Unknown | Gated | Unknown | `HTTP 401` | `ACCESS_UNAVAILABLE` |

## Discovery Summary
- **`ACCEPTED`:** `1` (Zenodo `25485809`, reserved strictly as **untouched independent evaluation**).
- **`CONDITIONALLY_ACCEPTED`:** `6` (none provide clean, non-synthetic, multi-region legitimate transactional ham for training).
- **`LICENSE_UNCLEAR`:** `3` (`NUS SMS Corpus`, `Roman Urdu Zenodo`, standalone `ExAIS_SMS` mirror).
- **`REJECTED`:** `4` (label noise, non-commercial/AI mix, LLM-synthetic, circular relabeling).
- **`ACCESS_UNAVAILABLE`:** `1` (`HTTP 401` gated).

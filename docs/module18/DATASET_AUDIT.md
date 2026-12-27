# Module 18 — Dataset Quality & Licensing Audit

All provenance records and SHA-256 checksums below were verified directly against `dataset-provenance/*.json` from GitHub Actions run [`52151254480`](https://github.com/pyrozblx-cell/AI-Personal-Security-Assistant/actions/runs/52151254480). No private messages, scraped personal SMS, or unverified user data are used.

## Audited Datasets

| Dataset | License | SHA-256 (verified from CI provenance) | Role | Key Quality Notes & Limitations |
| :--- | :--- | :--- | :--- | :--- |
| **UCI SMS Spam Collection (#228)** | CC BY 4.0 | `1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3` | Training / baseline (`msg-v1.0.0`) | ~2011 UK English; mixes marketing with scams; `<1.5%` transactional ham. |
| **UCI PhiUSIIL Phishing URL (#967)** | CC BY 4.0 | `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a` | Training / baseline (`url-v1.0.0`) | Severe HTTPS/homepage skew (100% legit URLs have `path_length == 0`). |
| **Mendeley SMS `Dataset_5971`** | CC BY 4.0 | `9bbf3188fdad81495d8e82825648b9b63b53fc86841a3d26c02629990b233cc3` | Deduplicated supplement + canonical holdout (`n=63`) | ~`84.6%` overlap with 2011 UCI dataset; deduplicated before splitting. |
| **IMC25 Smishing (English)** | CC BY 4.0 | `1bbd1e9e82c3ea023112207b80da268a5c4a07d2353c2b0898360ab037fa9a64` | Training (experimental candidates, class `1` only) | Single-class source → creates source-identity confounding without matched benign corpus. |
| **HF `SMS-dataset-sample-10k` (benign)** | MIT | `e5133915120cac8adb2cb5baff0ec9c96658fab961d943c32e11d757d0f222d9` | Training (experimental candidates, class `0` only) | `62.2%` `auto_not_otp`, `22.0%` synthetic, only `15.8%` `success`; `48.0%` Indian fintech skew; `44` rows contain raw emails (never logged/committed). |
| **Zenodo `10.5281/zenodo.25485809`** (`mixed-smishing.csv`) | CC BY 4.0 | `9f644f15c860199e16ac1235b414537766a3ee27b26593499470f9db5849367a` | **Untouched independent test** (`exais`, `audr`, `sms_gateway`) | `25,852` raw → `27` short (`<4`) excluded → `25,825` retained; `amo`/`mis` excluded from eval (overlap); `34` overlapping rows removed → **`10,124`** eval rows (`2,711` ham / `7,413` scam; balanced `5,422`). |
| **OpenPhish Community eval** | OpenPhish Community Terms (non-commercial/research) | `738c881e8082815e3adaf946b2e6b4cd87977b5fcc45ccf4dffc2418b7771bdc` | Independent URL eval | Non-commercial research terms only; never fetched/visited at runtime. |
| **PhreshPhish** | CC BY 4.0 | Logged in `phreshphish.json` | Modern URL research | Evaluated separately from `url-v1.0.0` training. |
| **`realistic-eval-v1.0.0`** | MIT (project-authored) | `dd71d16a1d68e4ec8ea98147e14fe23453e53e98028632499eb8f1d783639964` | Small structural regression benchmark (`n=42` msgs) | **Synthetic only** — must **not** be reported as real-world prevalence or accuracy. |

## Audited & Excluded External Datasets
- **`junioralive/india-spam-sms-classification` (MIT):** severe label noise (legitimate carrier notices and a GoI CERT-In advisory labeled `spam`).
- **`notd5a/malicious-benign-sms-mms-dataset` (`CC BY-NC-4.0`):** non-commercial license + heavy AI-generated mix + `8,956` truncated messages.
- **`Mendeley 10.17632/vmg875v4xs.1`:** LLM-generated/synthetic balanced data.
- **`shaghayegh-hp/Smishing_Dataset`:** circular keyword-based relabeling.
- **`gandharvbakshi/SMS-dataset-OTP-OTP_INTENT_Phishing`:** gated (`HTTP 401`).

## Critical Dataset Gap
No **human-collected, non-synthetic, properly licensed, multi-region legitimate transactional SMS corpus** matching modern smishing scripts and regions is currently available to this repository. Until such a corpus is acquired with verified licensing, source-identity confounding cannot be safely eliminated.

# Module 20 — Dataset Discovery

**Date:** `2026-12-29`
**Budget:** Zero-investment (free public research datasets only; no paywalls, purchases, or gated access bypasses).

## New Candidates Investigated in Module 20 (In Addition to 15 Audited in Module 19)

| # | Dataset | Publisher / Source | Region / Lang | License | Synthetic Status | Access | Decision |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 16 | **`Ranjit0034/finee-dataset`** | Hugging Face | `IN` (`en`/`hi`/`ta`/`te`/`bn`/`kn`) | `Apache-2.0` | **`2,419` claimed real + `150,100` synthetic** (mixed, **untagged**!) | Downloaded `valid.jsonl` & `test.jsonl` to scratch | **`CONDITIONALLY_ACCEPTED`** (cannot separate real from synthetic) |
| 17 | **`SMSDHL`** (`10.36227/techrxiv.173603655.53756505/v1`) | TechRxiv / IEEE Dataport | `IN` (`en`/Hindi/Dravidian) | `CC BY 4.0` (paper) | Human-collected (`8,812` ham / `2,799` spam) | No public raw CSV/JSONL on GitHub; IEEE Dataport / request-only | **`ACCESS_UNAVAILABLE`** |
| 18 | **Labeled Bangla SMS (`10.17632/hhd43jbv9p.1`)** | Mendeley Data | `BD` (`bn`) | `CC BY 4.0` | Human/regional spam-ham | Discovered; single non-English language, transactional subset unverified | **`CONDITIONALLY_ACCEPTED`** |
| 19 | **`rc-mathew/upi-transaction-narrations-synthetic`** | Hugging Face | `IN` (`en`) | Public card | **100% synthetic** | Not acquired | **`REJECTED`** (explicitly synthetic) |

## Re-Verified Existing Module 19 Candidates (Direct API Inspection)
- **`shariul-islam/bengali-sms-smishing-dataset`** (`MIT`, `BD`, `7,005` rows across `train`/`val`/`test`): downloaded `README.md` (`3,030` bytes) — lacks a distinct transactional-notification label and documented human-vs-synthetic proof → **`CONDITIONALLY_ACCEPTED`**.
- **Chichewa SMS Fraud (`10.5281/zenodo.14607454`, `CC BY 4.0`, `MW`, `2025-01-07`):** downloaded Zenodo API `record.json` (`7,883` bytes) — pre-tokenized CSVs + `.xlsx` with only `~338` core normal SMS (below `500`/region minimum) → **`CONDITIONALLY_ACCEPTED`**.
- **Untouched Eval Preserved:** `zenodo_25485809` remains **`ACCEPTED` (evaluation-only)**.

**Total unique datasets investigated across Modules 19–20:** **`19`**.

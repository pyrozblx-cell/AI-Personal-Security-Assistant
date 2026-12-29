# Module 20 — Regional Coverage Analysis

**Target:** `>= 3` verified ISO 3166-1 alpha-2 regions, **`>= 500`** eligible unique human-collected transactional legitimate SMS rows per region (**`>= 3,000`** total non-eval rows).

| Region (ISO 3166-1 alpha-2) | Non-Eval Eligible Rows | Eval-Only Rows (Reserved) | Candidate Sources | Gap |
| :--- | ---: | ---: | :--- | :--- |
| **`IN` (India)** | **`0`** | `0` | `finee` (untagged synthetic mix), `SMSDHL` (unavailable), `hf_sample_10k` (`62.2%` auto-labeled + `22%` synthetic) | Missing `>= 500` clean verified rows |
| **`BD` (Bangladesh)** | **`0`** | `0` | `bengali-sms-smishing-dataset`, `Mendeley hhd43jbv9p.1` | Single-language; transactional provenance unverified |
| **`MW` (Malawi)** | **`0`** | `0` | `zenodo_14607454` (Chichewa) | `~338` core normal rows < `500`/region; pre-tokenized |
| **`NG` (Nigeria)** | **`0`** | `443` (`exais`) | `zenodo_25485809` (eval-only) | Reserved for independent eval |
| **`EU` (Europe, multi)** | **`0`** | `190` (`audr`) | `zenodo_25485809` (eval-only) | Reserved for independent eval |
| **North America (`US`/`CA`)** | **`0`** | `0` | None found with open license & non-synthetic transactional ham | Missing `>= 500` clean rows |

**Qualifying non-eval regions:** **`0 / 3`**.

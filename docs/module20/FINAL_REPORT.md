# Module 20 — Final Report (Actual Dataset Acquisition)

**Repository:** `pyrozblx-cell/AI-Personal-Security-Assistant`
**Branch:** `main`
**Readiness Decision:** **`DATA_INSUFFICIENT`**
**Model Promotion Status:** **`MODEL_PROMOTION_BLOCKED`** (`url-v1.0.0`, `msg-v1.0.0` unchanged; `ENABLE_ML=false`, `ENABLE_THREAT_INTEL=false`, `ENABLE_AUTH=false`)

## Summary
- **Datasets investigated:** **`19`** unique public sources across Modules 19–20 (`+4` newly investigated in Module 20).
- **Actually downloaded/inspected in Module 20 (scratch, outside Git):**
  - `Ranjit0034/finee-dataset`: `README.md` (`4,936` B), `valid.jsonl` (`10,995,301` B, `7,625` rows, SHA-256 `a329be93a893ab55464f0a89b04db2f8a98b17211e74c14cfedbc847a8f66667`), `test.jsonl` (`11,004,726` B, `7,627` rows, SHA-256 `5403a22572f448312f323078b131713df5ac6b7d8e7e061f511785026ed494f0`).
  - `shariul-islam/bengali-sms-smishing-dataset`: `README.md` (`3,030` B).
  - `zenodo.org/api/records/14607454`: `record.json` (`7,883` B, `13` files listed).
- **Newly accepted for training:** **`0`**.
- **Eligible unique non-eval transactional rows:** **`0 / 3,000`**.
- **Qualifying non-eval ISO 3166-1 alpha-2 regions:** **`0 / 3`** (`>= 500` rows each).
- **Readiness gate result:** **`DATA_INSUFFICIENT`** (unchanged; thresholds **not** weakened).
- **Runtime model changes:** **None.**

## Realistic Next Acquisition Route (Zero-Investment)
1. **Direct academic outreach** to the **SMSDHL** authors (`10.36227/techrxiv.173603655.53756505/v1`) and **ExAIS / KTU Zenodo** maintainers requesting non-synthetic transactional ham splits with explicit redistribution terms.
2. **Ask `Ranjit0034/finee-dataset` maintainers** to publish the `2,419` real anonymized ICICI Bank SMS subset as a **separate tagged file** (`is_synthetic=false`).
3. **Wait for / track newly published `CC BY 4.0` multi-region human-collected transactional SMS corpora** (North America, Europe, South/SE Asia, Africa) rather than contaminating training with untagged synthetic or auto-labeled dumps.

## Deliverables
- [DATASET_DISCOVERY.md](DATASET_DISCOVERY.md) · [DATASET_ACQUISITION.md](DATASET_ACQUISITION.md) · [LICENSE_AND_PROVENANCE_AUDIT.md](LICENSE_AND_PROVENANCE_AUDIT.md) · [REGIONAL_COVERAGE.md](REGIONAL_COVERAGE.md) · [DATA_QUALITY_REPORT.md](DATA_QUALITY_REPORT.md) · [OVERLAP_AUDIT.md](OVERLAP_AUDIT.md)

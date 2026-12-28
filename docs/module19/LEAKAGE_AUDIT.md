# Module 19 — Leakage & Duplicate Audit

## Separation Levels Verified (CI Run `52151254480`)
- **Exact & normalized-text overlap:** `norm_overlap_count = 0` across `internal_split`, `independent_eval`, and `realistic_eval`.
- **Template-group overlap:** `group_overlap_count = 0` across all splits.
- **Source-level overlap:** `source_overlap_count = 0`:
  - Training sources: `hf_sample10k_benign`, `imc25_english`, `mendeley_2022_new`, `uci_2011`.
  - Independent eval sources: `audr`, `exais`, `sms_gateway`.
- **Removed Zenodo overlaps before evaluation:** **`34` rows** (`exais` `3` norm / `20` group; `sms_gateway` `14` group). `amo` (`4,186` norm overlap) and `mis` (`4,831` norm overlap) inside Zenodo `25485809` were **excluded from independent evaluation** entirely.
- **Known duplicate risks in unacquired sources:** `NUS SMS Corpus` supplied `3,375` ham rows to UCI `#228`; `ExAIS_SMS` standalone GitHub mirror duplicates `exais` inside Zenodo `25485809`.

## Automated Enforcement
- `backend/app/ml/module19_dataset_audit.py::compute_dataset_leakage()` checks exact, normalized (`<num>`-folded), and source-level overlap, covered by `backend/tests/test_module19_dataset_audit.py`.

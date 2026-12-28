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
- `backend/app/ml/module19_dataset_audit.py::compute_dataset_leakage()` checks exact, normalized (`<num>`-folded), and source-level overlap.
- `evaluate_readiness()` requires actual normalized SHA-256 hash sets via `normalized_hashes_by_dataset` (Module 19.3 fail-closed enforcement). Missing hash maps, missing dataset IDs, malformed SHA-256 digests, or count mismatches against `overlap_audit.unique_normalized_hashes` exclude the dataset — declared metadata can never substitute for actual hash evidence.
- `is_verified_single_region()` validates against the locally maintained 249-code **ISO 3166-1 alpha-2** allowlist (`ISO_3166_1_ALPHA2`, source: ISO 3166 Maintenance Agency, zero network calls).
- **Overlap-detection limitations:** normalized SHA-256 hashing catches exact matches, case/whitespace variants, and digit substitutions (`<num>`), but cannot catch paraphrasing, translations, truncated variants, or heavily obfuscated near-duplicates; semantic/fuzzy deduplication remains required when acquiring new corpora.
- All checks are covered by `backend/tests/test_module19_dataset_audit.py`.

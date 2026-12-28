# Module 19 — License & Redistribution Audit

## Acceptance Checklist (Applied to All 15 Candidates)
1. Identifiable publisher and official source URL (`https://`).
2. Explicit, documented license permitting research and redistribution.
3. Collection methodology understood and non-synthetic status established.
4. Defensible label provenance (no circular keyword relabeling).
5. Privacy risks assessed (no unnecessary PII, phone numbers, or raw emails committed).
6. Compatible with the repository's intended research/distribution (no silent mixing of `CC BY-NC` with permissive code).

## Key License Findings
- **Permissive & compatible (`CC BY 4.0` / `MIT`):** `uci_sms_spam_228`, `mendeley_dataset_5971`, `imc25_smishing_en`, `hf_sms_sample_10k_benign`, `zenodo_25485809`, `zenodo_14607454_chichewa`, `hf_bengali_sms_smishing`.
- **Blocked on license clarity (`LICENSE_UNCLEAR`):**
  - **NUS SMS Corpus:** academic citation requested, no explicit CC/MIT redistribution license.
  - **Roman Urdu Phishing SMS (`10.5281/zenodo.21810885`):** custom/unverified license metadata.
  - **ExAIS_SMS standalone GitHub mirror:** no `LICENSE` file in repository (already covered via Zenodo `25485809` `CC BY 4.0` citation).
- **Rejected on license + quality:** `notd5a/malicious-benign-sms-mms-dataset` uses `CC BY-NC 4.0` (non-commercial) and mixes AI-generated records with truncations.
- **No repository-wide license invented:** upstream dataset licenses remain clearly attributed per source.

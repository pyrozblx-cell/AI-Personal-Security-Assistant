# Module 22 — Final Report (Outreach Execution & Dataset Acquisition)

**Repository:** `pyrozblx-cell/AI-Personal-Security-Assistant`  
**Branch:** `main`  
**Last status update:** 2026-12-29  
**Data readiness:** **`DATA_INSUFFICIENT`**  
**Model promotion:** **`MODEL_PROMOTION_BLOCKED`** (`url-v1.0.0`, `msg-v1.0.0` unchanged; `ENABLE_ML=false`, `ENABLE_THREAT_INTEL=false`, `ENABLE_AUTH=false`)

## Completed

- **Module 21 intake test gap:** `backend/tests/test_module21_intake.py` expanded from 11 bundled functions to 25 distinct test functions.
- **FinEE outreach:** Hugging Face Discussion #4 posted by `pyrozblx`; awaiting maintainer response. https://huggingface.co/datasets/Ranjit0034/finee-dataset/discussions/4
- **SMSDHL initial outreach:** sent to the then-published NIT Silchar address `ramanujam@cse.nits.ac.in`.
- **SMSDHL researcher response:** received on 2026-12-29. Dr. Ramanujam confirmed he left NIT Silchar and joined NIT Puducherry on 2026-10-30. The response did not answer dataset access or transactional-ham questions.
- **SMSDHL follow-up:** sent to the current official NIT Puducherry address `ramanujam.e@nitpy.ac.in`, verified on the NIT Puducherry CSE directory. Asked for access, transactional-ham counts, collection/consent/provenance, licence and permitted model uses. Gmail message ID: `1a2c220cd56a9ab3`.
- **Mendeley candidate:** `10.17632/znsk27yk3h.2`, Financial scams detection dataset, CC BY 4.0. Public metadata lists a 46.3 KB CSV and describes English/Bangla financial scam and ham messages collected with consent and anonymized. Actual row counts, channel mix, label distribution and transactional-ham counts remain unverified.
- **ExAIS / KTU:** existing `10.5281/zenodo.25485809` remains isolated as an untouched independent evaluation set; no training use.
- **SMSDHL public dataset evidence:** author's page describes nearly 7,700 Dravidian-language spam/ham messages and 3,894 Hindi messages. Ham is described as mostly normal/personal messages, not specifically transactional financial notifications. It is potentially useful for multilingual spam research but not yet eligible for the transactional-ham gate.

## Pending / blockers

1. Await Dr. Ramanujam's response to the follow-up.
2. Obtain and inspect the actual Mendeley CSV; request aggregate transactional-ham counts and supporting provenance/consent/permission documentation from contributors. No verified direct author email was found, so no address has been guessed and no message is claimed sent.
3. Await FinEE maintainer response; do not count the claimed 2,419 real records until they are separately identifiable and permissions/provenance are documented.
4. ExAIS authors have not been contacted; do not use the evaluation corpus for training.

## Acceptance gate (unchanged)

- At least 3,000 eligible unique, human-collected, non-synthetic legitimate transactional SMS overall.
- At least 3 verified ISO 3166-1 alpha-2 countries, with at least 500 qualifying messages per country.
- Compatible licence and evidence for academic/commercial model training and derived-model distribution.
- Documented collection method, consent/privacy safeguards, labels, source provenance and deduplication.
- No overlap with reserved independent evaluation data.

**Accepted new records:** 0 / 3,000.  
**Qualifying countries:** 0 / 3.  
**Researcher responses:** 1 SMSDHL administrative reply; no dataset access/provenance answer yet.  
**No dataset has been accepted and no model has been promoted.** Runtime artifacts and disabled-by-default flags remain unchanged.

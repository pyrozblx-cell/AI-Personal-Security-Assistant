# Module 22 — Outreach Tracker and Research Correspondence

**Last updated:** 2026-12-29  
**Project:** AI Personal Security Assistant  
**Rule:** A draft is not a sent message. A dataset-card claim is not independently verified provenance.

## 1. SMSDHL — NIT Silchar / NIT Puducherry

- **Researchers:** Dr. Ramanujam E; A M Abirami and collaborators.
- **Original official contact:** `ramanujam@cse.nits.ac.in` (published on NIT Silchar faculty page).
- **Current official contact:** `ramanujam.e@nitpy.ac.in` (published on NIT Puducherry CSE faculty directory).
- **Researcher dataset page:** https://sites.google.com/cse.nits.ac.in/ramanujamge/publications/datasets-offered
- **Paper:** https://doi.org/10.36227/techrxiv.173603655.53756505/v1
- **Initial inquiry:** `SENT` on 2026-12-29 to the previously published NIT Silchar address.
- **Researcher reply:** `RECEIVED` on 2026-12-29. Dr. Ramanujam stated that he left NIT Silchar and joined NIT Puducherry as Assistant Professor on 2026-10-30, and supplied updated contact details. No dataset access/provenance answer was included in that reply.
- **Follow-up:** `SENT` on 2026-12-29 to the current official NIT Puducherry address `ramanujam.e@nitpy.ac.in`, asking for access, transactional-ham counts, provenance, consent, licence and permitted model uses.
- **Follow-up Gmail message ID:** `1a2c220cd56a9ab3`.

### Evidence and fit

The author's dataset page describes nearly 7,700 Dravidian-language spam/ham messages and a separate Hindi dataset of 3,894 messages. It says the Dravidian corpus was collected through a Google Form distributed to friends/contacts and labelled by language experts; Hindi messages were contributed from students' experiences and peers. The page describes ham as mostly normal messages, not specifically bank/UPI/payment transaction alerts. Access is through IEEE DataPort.

**Decision:** Relevant for multilingual spam research; not yet eligible for the transactional-ham acquisition gate. Await the researcher's direct clarification and dataset documentation.

## 2. ExAIS / KTU Zenodo — DOI 10.5281/zenodo.25485809

- **Authors:** Liutkevičius, A.; Janavičiūtė, A.; Morkevičius, N.
- **Current status:** `NOT_SENT`
- **Handling rule:** Existing record remains reserved as an untouched independent evaluation set. Do not train on it or move its records into training. Any additional non-overlapping release must have separate provenance and permission evidence.

## 3. FinEE — Ranjit0034/finee-dataset

- **Discussion:** https://huggingface.co/datasets/Ranjit0034/finee-dataset/discussions/4
- **Current status:** `DISCUSSION_POSTED_AWAITING_MAINTAINER_RESPONSE`
- **Posted by:** `pyrozblx`
- **Request:** Separate genuine-only anonymized ICICI subset; methodology distinguishing genuine and synthetic records; collection, consent and privacy safeguards; counts by category/language/template; academic and commercial training/derived-model permissions; access conditions/costs.
- **Important limitation:** The dataset card claims 2,419 real records among synthetic records, but the inspected JSONL schema did not expose a per-record provenance field. Do not count or train on the claimed subset until it is separately identified and permissions are clarified.

## 4. Financial scams detection dataset — Mendeley Data

- **Record:** https://data.mendeley.com/datasets/znsk27yk3h/2
- **DOI:** 10.17632/znsk27yk3h.2
- **Contributors:** Al Rafi Ahmed; Gazi Faizul Islam
- **Institution:** International University of Business Agriculture and Technology
- **Licence shown:** CC BY 4.0
- **Dataset card claim:** Real financial scam and non-scam messages in English and Bangla; collected from university students/general public through Google Forms, handwritten submissions and direct observation of SMS/chats/emails with consent; anonymized and manually labelled.
- **File:** `Financial scams detection dataset.csv`, listed at 46.3 KB.
- **Current status:** `CANDIDATE_METADATA_VERIFIED_FILE_CONTENT_NOT_YET_AUDITED`
- **Limitation:** Public metadata does not provide row count, label distribution, channel breakdown, transactional-ham counts or message-level provenance. The small file size is not a sample-count measurement. Do not accept or train until the actual CSV and supporting documentation are inspected and permissions clarified.

## 5. Acceptance gate (unchanged)

A candidate contributes to the acquisition target only after all requirements are evidenced:
- At least 3,000 eligible unique, human-collected, non-synthetic legitimate transactional SMS overall.
- At least 3 verified ISO 3166-1 alpha-2 countries, with at least 500 qualifying messages per country.
- Compatible licence and explicit evidence for the intended academic/commercial model-training and derived-model use.
- Documented collection method, consent/privacy safeguards, labels, source provenance and deduplication.
- No overlap with the reserved independent evaluation data.

**Current accepted new records:** 0.  
**Current qualifying countries:** 0.  
**Model promotion:** remains blocked; runtime artifacts and disabled-by-default feature flags remain unchanged.

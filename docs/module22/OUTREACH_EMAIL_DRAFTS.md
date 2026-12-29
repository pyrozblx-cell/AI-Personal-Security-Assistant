# Module 22 — Outreach Tracker and Research Correspondence

**Last updated:** 2026-12-29  
**Project:** AI Personal Security Assistant  
**Rule:** A draft is not a sent message. A dataset-card claim is not independently verified provenance.

## 1. SMSDHL — NIT Silchar

- **Researchers:** Ramanujam Elangovan and A M Abirami
- **Official contact:** `ramanujam@cse.nits.ac.in` (published on Dr. Ramanujam's NIT Silchar profile)
- **Researcher dataset page:** https://sites.google.com/cse.nits.ac.in/ramanujamge/publications/datasets-offered
- **Paper:** https://doi.org/10.36227/techrxiv.173603655.53756505/v1
- **Current status:** `GMAIL_DRAFT_CREATED_NOT_SENT`
- **Gmail draft:** saved in the connected Gmail account; awaiting user review/approval before sending.

### Evidence and fit

The author's page describes nearly 7,700 Dravidian-language spam/ham messages and a separate Hindi dataset of 3,894 messages. It says the Dravidian corpus was collected through a Google Form distributed to friends/contacts and labelled by language experts; Hindi messages were contributed from students' experiences and peers. The page describes ham as mostly normal messages, not specifically bank/UPI/payment transaction alerts. Access is through IEEE DataPort.

**Decision:** Relevant for multilingual spam research; not yet eligible for the transactional-ham acquisition gate. Ask the authors whether any ham subset consists of legitimate financial/transactional notifications and request exact counts, provenance, consent/privacy documentation, licence and access terms.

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

## 4. Additional candidate — Financial scams detection dataset (Mendeley Data)

- **Record:** https://data.mendeley.com/datasets/znsk27yk3h/2
- **DOI:** 10.17632/znsk27yk3h.2
- **Contributors:** Al Rafi Ahmed; Gazi Faizul Islam
- **Licence shown:** CC BY 4.0
- **Dataset card claim:** Real financial scam and non-scam messages in English and Bangla; collected from university students/general public through Google Forms, handwritten submissions and direct observation of SMS/chats/emails with consent; anonymized and manually labelled.
- **Current status:** `CANDIDATE_NEEDS_FILE_AUDIT_AND_TRANSACTIONAL_SUBSET_COUNTS`
- **Limitation:** The public description does not establish how many ham messages are specifically legitimate transactional notifications, nor does the small 46.3 KB file size establish an adequate sample count. Audit the actual CSV and contact contributors for detailed provenance, category counts, licence scope and consent details before acceptance.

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

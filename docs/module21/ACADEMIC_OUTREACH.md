# Module 21 — Academic Dataset Outreach Drafts

**Outreach Status:** **ALL `NOT_SENT`** (drafts prepared for manual review and sending by the project owner; zero emails sent automatically; zero researcher names, emails, or affiliations fabricated).

---

## Target A — SMSDHL (`10.36227/techrxiv.173603655.53756505/v1`)
- **Official contact page:** https://doi.org/10.36227/techrxiv.173603655.53756505/v1 *(use author correspondence link on TechRxiv/IEEE Dataport; no email fabricated here)*
- **Response status:** `NOT_SENT`
- **Evidence required before acceptance:** explicit redistribution & commercial-use license for raw dataset, `ham_transactional` vs. personal `ham` separation, region/language per row, human-vs-synthetic proof, anonymization method, collection period, SHA-256 checksum.

### Draft Message
> **Subject:** Academic Research Access Request — SMSDHL Dataset (Legitimate Transactional SMS Subset)
>
> Dear SMSDHL Research Authors,
>
> I am maintaining an open educational cybersecurity research project (*AI Personal Security Assistant*) focused on reducing false positives on legitimate transactional SMS messages (banking, payment, delivery, and security notifications) while preserving strong phishing/smishing detection.
>
> After reviewing your preprint (`10.36227/techrxiv.173603655.53756505/v1`), I would like to inquire whether an anonymized research download of the SMSDHL dataset (or its legitimate transactional ham subset) is available under documented licensing terms. Specifically, it would help to confirm:
> 1. License and permissions for academic, redistribution, and potential commercial research use.
> 2. Label definitions distinguishing legitimate transactional notifications from personal messages.
> 3. Original language and geographical region metadata per record.
> 4. Collection period, methodology, and human-collected vs. synthetic status.
> 5. Anonymization steps applied to remove personal identifiers, OTPs, and account numbers.
>
> No private or un-anonymized customer information is requested. Thank you for considering this request.
>
> Best regards,  
> *[Project Owner Name / Contact]*

---

## Target B — ExAIS / KTU Zenodo Maintainers (`10.5281/zenodo.25485809`)
- **Official contact page:** https://doi.org/10.5281/zenodo.25485809
- **Response status:** `NOT_SENT`
- **Evidence required before acceptance:** confirmation of original vs. translated rows, separate non-overlapping training candidate subset (do **not** reuse current eval rows!), regional/language metadata, collection methodology, redistribution & commercial-use permissions.

### Draft Message
> **Subject:** Research Inquiry — Additional Non-Overlapping Transactional Ham Data (`10.5281/zenodo.25485809`)
>
> Dear Dataset Maintainers,
>
> Thank you for publishing the `CC BY 4.0` smishing dataset on Zenodo (`10.5281/zenodo.25485809`). We currently keep it strictly isolated as an untouched independent evaluation benchmark in our educational security research project (*AI Personal Security Assistant*).
>
> We would like to ask whether any additional **non-overlapping**, anonymized legitimate transactional ham records (or separate original-vs-translated metadata) exist that could be evaluated for training research under explicit `CC BY 4.0` terms. Specifically:
> 1. Separation of original vs. translated messages.
> 2. Region, language, and collection-period metadata.
> 3. Confirmation of human-collected vs. synthetic status and anonymization steps.
> 4. Any related open-licensed transactional SMS releases recommended for training.
>
> Best regards,  
> *[Project Owner Name / Contact]*

---

## Target C — FinEE Dataset Maintainers (`Ranjit0034/finee-dataset`)
- **Official contact page:** https://huggingface.co/datasets/Ranjit0034/finee-dataset *(Community / Discussions tab)*
- **Response status:** `NOT_SENT`
- **Evidence required before acceptance:** separate release of the claimed `2,419` real anonymized ICICI Bank SMS subset with row-level provenance tags (`is_synthetic=false`), collection method, anonymization details, and confirmed `Apache-2.0` licensing for those real rows.

### Draft Message
> **Subject:** Request to Publish Real Anonymized Subset Separately (`Ranjit0034/finee-dataset`)
>
> Dear FinEE Maintainers,
>
> Thank you for releasing `Ranjit0034/finee-dataset` under `Apache-2.0`. While auditing `data/valid.jsonl` and `data/test.jsonl`, we noticed the JSONL records contain only the `messages` field with no `source` or `is_synthetic` indicator, making it impossible to separate the 2,419 real anonymized ICICI Bank SMS messages mentioned in the dataset card from the synthetic/Markov samples.
>
> Would it be possible to publish the real anonymized subset as a separate file (with no private customer information) including fields such as `message_id`, `message`, `label`, `source`, `region`, `language`, `is_synthetic`, `collection_method`, `license`, and `collection_date` (where available)?
>
> Best regards,  
> *[Project Owner Name / Contact]*

# Module 20 — Data Quality Report

## Critical Finding: Untagged Synthetic Mixing in `Ranjit0034/finee-dataset`
Direct inspection of downloaded files (`valid.jsonl`: `7,625` rows; `test.jsonl`: `7,627` rows) proved the top-level JSONL schema is **solely `['messages']`**.
- **Zero** `source` field.
- **Zero** `is_synthetic` field.
- **Zero** bank-provenance tag.
- Consequently, the `2,419` claimed real anonymized ICICI Bank SMS messages **cannot be separated** from the `150,100` grammar/Markov synthetic samples (`98.4%` synthetic). Treating this dataset as human-collected would contaminate training with synthetic templates.

## Other Candidates Audited
- **`shariul-islam/bengali-sms-smishing-dataset` (`MIT`):** labels are `smish`, `promo`, `normal` — no dedicated transactional category and no human-vs-synthetic proof in the dataset card.
- **`zenodo_14607454` (Chichewa, `CC BY 4.0`):** pre-tokenized CSVs + `.xlsx`; only `~338` core normal messages (below `500`/region minimum).
- **`rc-mathew/upi-transaction-narrations-synthetic`:** explicitly `100%` synthetic — rejected.
- **`SMSDHL`:** preprint reports `8,812` ham / `2,799` spam across 6 Indian languages, but raw CSV/JSONL is not openly downloadable without institutional/IEEE Dataport access.

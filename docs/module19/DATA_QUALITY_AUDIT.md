# Module 19 — Data Quality Audit

## Genuine vs. Synthetic / Auto-Labeled Breakdown
- **UCI SMS Spam Collection (`#228`):** human-collected (~2011 UK/SG), only `61` transactional ham rows (`<1.5%`).
- **Mendeley `Dataset_5971`:** ~`84.6%` overlap with UCI `#228`; only `65` transactional ham rows.
- **`hf_sample_10k` benign (`7,404` rows):** **`4,606` (`62.21%`) `auto_not_otp`**, **`1,632` (`22.04%`) synthetic**, only **`1,166` (`15.75%`) `success`**; `48.00%` Indian fintech skew; **`44` rows contain raw emails** (excluded from logs/commits).
- **Zenodo `25485809` (`mixed-smishing.csv`):** `25,852` raw → `27` excluded (`short_message_lt4: 27`, `invalid_label: 0`, `missing_message: 0`) → `25,825` retained. Untouched independent eval retains **`633` human-collected transactional ham rows** (`exais=443` 2015 Nigeria, `audr=190` 2026 EU) — **must stay isolated from training**.
- **Rejected for quality:** `india-spam-sms-classification` (legitimate Airtel/Vi/CERT-In advisories labeled `spam`), `notd5a` (`8,956` truncated + AI mix + mislabeled service notices), `Mendeley vmg875v4xs.1` (LLM-generated), `shaghayegh-hp` (circular keyword relabeling).

## Regional & Language Coverage Gap
- Acquired clean transactional ham covers **only 2 evaluation regions** (`NG` 2015 and `EU` 2026), with **`0` clean non-synthetic multi-region transactional training datasets** meeting our pre-declared criteria.
- Newly discovered `CC BY 4.0`/`MIT` datasets (`Chichewa`, `Bengali`) are single-language low-resource regional corpora and do not close the English/multi-region transactional ham shortage.

# Datasets & Provenance Policy

Raw downloaded datasets are excluded from version control via `.gitignore` (`datasets/raw/`, `datasets/processed/`). Provenance records (source URLs, licenses, DOIs, retrieval timestamps, and SHA-256 digests) are stored in `datasets/provenance/`.

## Documented Public Datasets

### 1. UCI SMS Spam Collection (Message Classification Baseline)
- **Source:** https://archive.ics.uci.edu/dataset/228/sms+spam+collection
- **DOI:** https://doi.org/10.24432/C5CC84
- **License:** CC BY 4.0
- **Citation:** Almeida, T. & Hidalgo, J. (2011). *SMS Spam Collection*. UCI ML Repository.
- **Original labels:** `ham` (legitimate SMS) and `spam` (unsolicited/promotional/scam SMS).
- **Canonical mapping:** `ham -> 0`, `spam -> 1`.
- **Limitations:** Collected ~2011; English-only; `spam` mixes commercial marketing with scams and does not cover modern bank/UPI, crypto, WhatsApp, or AI-generated phishing messages.

### 2. UCI PhiUSIIL Phishing URL Dataset (URL Classification Baseline)
- **Source:** https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
- **DOI:** https://doi.org/10.1016/j.cose.2023.103545
- **License:** CC BY 4.0
- **Citation:** Prasad, A. & Chandra, S. (2024). *PhiUSIIL Phishing URL Dataset*. *Computers & Security* / UCI ML Repository.
- **Original labels:** `1` = legitimate URL, `0` = phishing URL.
- **Canonical mapping:** `1 -> 0` (legitimate), `0 -> 1` (phishing). *(Explicitly inverted so `1` is always the malicious class across this project.)*
- **Columns used:** Only raw `URL` and `label`. Webpage HTML/source-code features are intentionally ignored so the assistant stays strictly offline and never fetches user-submitted URLs.
- **Limitations:** Exhibits strong HTTPS skew between legitimate and phishing URLs; see the HTTPS-only subset and no-HTTPS ablation in `ml-models/url-classification/model_card.md`.

## Safe Retrieval & Reproduction
From `backend/`:
```powershell
.\.venv\Scripts\python.exe -m app.ml.download_datasets
```
The downloader verifies HTTPS scheme, blocks ZIP path traversal (Zip-Slip) and symlinks, and writes SHA-256 provenance JSON under `datasets/provenance/`.

## Policy for Adding Future Datasets
- Verify dataset license and permitted use before downloading.
- Remove personal data and secrets; never commit private messages or real credentials.
- Document label definitions explicitly; never silently mix incompatible label schemes.
- Keep train/validation/test splits grouped by domain or message template to prevent leakage.

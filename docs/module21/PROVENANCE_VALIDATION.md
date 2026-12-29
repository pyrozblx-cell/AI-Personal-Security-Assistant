# Module 21 — Provenance Validation

Every dataset entering `run_dataset_intake()` must satisfy:
- `source_url` uses `https://`.
- `license` is in `COMPATIBLE_LICENSES` (`CC BY 4.0`, `MIT`, `Apache-2.0`, `CC0 1.0`).
- `redistribution_allowed is True` and `commercial_use_allowed is True`.
- `synthetic_status == "human_collected"`.
- Non-empty `collection_methodology`.
- `region` is a valid **ISO 3166-1 alpha-2** code from the locally maintained 249-code `ISO_3166_1_ALPHA2` allowlist.
- Actual file SHA-256 matches `expected_sha256` when supplied.
- Any failure fails closed (`QUARANTINED`, `SYNTHETIC_ONLY`, or `REJECTED`).

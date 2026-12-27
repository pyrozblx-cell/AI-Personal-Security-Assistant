r"""Safe downloader for Module 13 independent modern SMS validation dataset.

Downloads strictly a static CSV file over HTTPS with SHA-256 verification — never
executes downloaded scripts or visits embedded URLs:
- Zenodo ``10.5281/zenodo.25485809`` (Liutkevicius et al., Kaunas University of
  Technology, published 2026-12-21, CC BY 4.0): ``mixed-smishing.csv`` (~4.0 MB,
  25,852 records combining UCI ham, Mendeley ham, ExAIS_SMS ham, 367 author-collected
  European carrier/transactional ham messages, and 12,927 IEEE S&P 2024 SMS_Gateway
  fraudulent smishing messages).

Downstream evaluation strictly EXCLUDES ``amo`` (UCI) and ``mis`` (Mendeley) subsets
from the independent evaluation split to avoid overlap with training corpora.

Usage (from backend/ directory):
    python -m app.ml.download_m13_datasets
"""

import hashlib
import json
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
RAW_M13_DIR = PROJECT_ROOT / "datasets" / "raw" / "m13"
PROVENANCE_DIR = PROJECT_ROOT / "datasets" / "provenance"

ZENODO_MIXED_SMISHING_URL = "https://zenodo.org/api/records/25485809/files/mixed-smishing.csv/content"
ZENODO_EXPECTED_SHA256 = "9f644f15c860199e16ac1235b414537766a3ee27b26593499470f9db5849367a"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download_https(url: str, dest: Path, timeout: int = 120) -> str:
    if not url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS dataset URL: {url}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "AI-Personal-Security-Assistant/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp, dest.open("wb") as out:
        while True:
            chunk = resp.read(131_072)
            if not chunk:
                break
            out.write(chunk)
    return _sha256_file(dest)


def download_all() -> dict[str, object]:
    RAW_M13_DIR.mkdir(parents=True, exist_ok=True)
    PROVENANCE_DIR.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.now(UTC).isoformat()

    csv_path = RAW_M13_DIR / "zenodo_mixed_smishing.csv"
    actual_sha = _download_https(ZENODO_MIXED_SMISHING_URL, csv_path)
    if actual_sha != ZENODO_EXPECTED_SHA256:
        raise AssertionError(
            "Zenodo mixed-smishing.csv SHA-256 mismatch: "
            f"expected {ZENODO_EXPECTED_SHA256}, got {actual_sha}"
        )

    provenance = {
        "key": "zenodo_mixed_smishing_25485809",
        "name": "Dataset for smishing message classification (Zenodo 25485809)",
        "source_page": "https://zenodo.org/records/25485809",
        "doi": "10.5281/zenodo.25485809",
        "download_url": ZENODO_MIXED_SMISHING_URL,
        "publication_date": "2026-12-21",
        "creators": [
            "Liutkevicius, Agnius",
            "Janaviciute, Audrone",
            "Morkevicius, Nerijus",
        ],
        "license": "CC BY 4.0",
        "retrieved_at_utc": now_iso,
        "sha256": actual_sha,
        "size_bytes": csv_path.stat().st_size,
        "components": {
            "amo": "UCI SMS Spam Collection ham (EXCLUDED from independent eval — overlaps training)",
            "mis": "Mendeley Dataset_5971 ham (EXCLUDED from independent eval — overlaps UCI/Mendeley)",
            "exais": "ExAIS_SMS (FUNAAB, Nigeria, Onashoga et al. 2015) human-collected ham including bank alerts",
            "audr": "Author-collected 2026 European carrier/billing/roaming transactional ham",
            "hex24_sms_gateway": "SMS_Gateway (IEEE S&P 2024, Nahapetyan et al.) real fraudulent smishing",
        },
        "canonical_label_mapping": {"ham": 0, "scam": 1},
        "safety_note": (
            "Static CSV only. Embedded URLs are never visited or fetched. "
            "No raw personal emails or phone numbers are logged or committed."
        ),
    }
    (PROVENANCE_DIR / "zenodo_mixed_smishing.json").write_text(
        json.dumps(provenance, indent=2),
        encoding="utf-8",
    )

    summary = {"zenodo_mixed_smishing_sha256": actual_sha, "size_bytes": csv_path.stat().st_size}
    print("M13_DATASETS_DOWNLOADED_OK")
    print(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    download_all()

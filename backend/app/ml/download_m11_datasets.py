r"""Safe downloader for Module 11 modern independent ML datasets (evaluation & experiments).

Downloads strictly static data over HTTPS — NEVER visits, executes, or renders URLs/HTML:
1. ``phreshphish/phreshphish`` (CC BY 4.0, 2024–2025): single lightweight train/test parquet shards
   (``train-000.parquet`` ~49.6 MB, ``test-000.parquet`` ~55.3 MB). Only metadata columns
   (``url``, ``label``, ``date``, ``target``) are read downstream — HTML is ignored.
2. Mendeley ``Dataset_5971.zip`` (DOI ``10.17632/f45bkkt8pr.1``, CC BY 4.0, Mishra & Soni 2022):
   5,971 SMS messages (``ham``, ``spam``, ``smishing``). Verified against official SHA-256.
   Python scripts published alongside the dataset on Mendeley are NOT downloaded or executed.
3. OpenPhish Community Feed (evaluation recall only — never trained on): raw URL text file.

Usage (from backend/ directory):
    python -m app.ml.download_m11_datasets
"""

import hashlib
import json
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from app.ml.download_datasets import safe_extract_zip

PROJECT_ROOT = Path(__file__).resolve().parents[3]
RAW_M11_DIR = PROJECT_ROOT / "datasets" / "raw" / "m11"
PROVENANCE_DIR = PROJECT_ROOT / "datasets" / "provenance"

MENDELEY_SMS_URL = (
    "https://data.mendeley.com/public-files/datasets/f45bkkt8pr/files/"
    "edb361de-918d-469f-9106-e84823830665/file_downloaded"
)
MENDELEY_SMS_EXPECTED_SHA256 = "9bbf3188fdad81495d8e82825648b9b63b53fc86841a3d26c02629990b233cc3"

PHRESHPHISH_SHARDS: dict[str, str] = {
    "phreshphish_train_000.parquet": (
        "https://huggingface.co/datasets/phreshphish/phreshphish/resolve/main/data/train-000.parquet"
    ),
    "phreshphish_test_000.parquet": (
        "https://huggingface.co/datasets/phreshphish/phreshphish/resolve/main/data/test-000.parquet"
    ),
}

OPENPHISH_FEED_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download_https(url: str, dest: Path, timeout: int = 180) -> str:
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
    RAW_M11_DIR.mkdir(parents=True, exist_ok=True)
    PROVENANCE_DIR.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.now(UTC).isoformat()

    # 1. Mendeley SMS Phishing (CC BY 4.0) — exact SHA-256 verified!
    mendeley_zip = RAW_M11_DIR / "Dataset_5971.zip"
    mendeley_sha = _download_https(MENDELEY_SMS_URL, mendeley_zip)
    if mendeley_sha != MENDELEY_SMS_EXPECTED_SHA256:
        raise AssertionError(
            f"Mendeley Dataset_5971.zip SHA-256 mismatch: expected {MENDELEY_SMS_EXPECTED_SHA256}, got {mendeley_sha}"
        )
    extracted = safe_extract_zip(mendeley_zip, RAW_M11_DIR / "mendeley_sms")
    mendeley_prov = {
        "key": "mendeley_sms_phishing",
        "name": "SMS Phishing Dataset for Machine Learning and Pattern Recognition",
        "source_page": "https://data.mendeley.com/datasets/f45bkkt8pr",
        "doi": "10.17632/f45bkkt8pr.1",
        "license": "CC BY 4.0",
        "citation": "Mishra, S. & Soni, D. (2022). SMS Phishing Dataset for ML and Pattern Recognition. Mendeley Data.",
        "retrieved_at_utc": now_iso,
        "archive_sha256": mendeley_sha,
        "extracted_files": extracted,
        "canonical_label_mapping": {"ham": 0, "spam": 1, "smishing": 1},
    }
    (PROVENANCE_DIR / "mendeley_sms.json").write_text(json.dumps(mendeley_prov, indent=2), encoding="utf-8")

    # 2. PhreshPhish parquet shards (CC BY 4.0, 2024–2025 temporal URLs)
    phresh_hashes: dict[str, str] = {}
    for fname, url in PHRESHPHISH_SHARDS.items():
        dest = RAW_M11_DIR / fname
        phresh_hashes[fname] = _download_https(url, dest, timeout=240)
    phresh_prov = {
        "key": "phreshphish_shards",
        "name": "PhreshPhish (lightweight shards train-000 + test-000)",
        "source_page": "https://huggingface.co/datasets/phreshphish/phreshphish",
        "license": "CC BY 4.0",
        "retrieved_at_utc": now_iso,
        "columns_used": ["url", "label", "date", "target"],
        "safety_note": "HTML column is ignored and never executed; URLs are treated strictly as text strings.",
        "shard_sha256": phresh_hashes,
        "canonical_label_mapping": {"benign": 0, "phish": 1},
    }
    (PROVENANCE_DIR / "phreshphish.json").write_text(json.dumps(phresh_prov, indent=2), encoding="utf-8")

    # 3. OpenPhish community feed (evaluation-only phishing recall check — never trained on)
    op_path = RAW_M11_DIR / "openphish_feed.txt"
    op_sha = _download_https(OPENPHISH_FEED_URL, op_path, timeout=60)
    op_lines = [line.strip() for line in op_path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
    op_prov = {
        "key": "openphish_community_eval",
        "name": "OpenPhish Community Feed (GitHub mirror, snapshot for eval-only recall)",
        "source_page": "https://github.com/openphish/public_feed",
        "download_url": OPENPHISH_FEED_URL,
        "license": "OpenPhish Community Terms (free non-commercial/research use)",
        "retrieved_at_utc": now_iso,
        "url_count": len(op_lines),
        "sha256": op_sha,
        "safety_note": "Evaluation only; never mixed into training; URLs are never visited or fetched.",
    }
    (PROVENANCE_DIR / "openphish_eval.json").write_text(json.dumps(op_prov, indent=2), encoding="utf-8")

    summary = {
        "mendeley_sha256": mendeley_sha,
        "phreshphish_shards": phresh_hashes,
        "openphish_count": len(op_lines),
        "openphish_sha256": op_sha,
    }
    print("M11_DATASETS_DOWNLOADED_OK")
    print(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    download_all()

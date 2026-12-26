r"""Safely download documented, CC BY 4.0 licensed datasets from UCI ML Repository.

Usage (from backend/ directory):
    .\.venv\Scripts\python.exe -m app.ml.download_datasets
"""

import hashlib
import json
import urllib.request
import zipfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
RAW_DIR = PROJECT_ROOT / "datasets" / "raw"
PROVENANCE_DIR = PROJECT_ROOT / "datasets" / "provenance"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class DatasetSpec:
    key: str
    name: str
    source_page: str
    download_url: str
    doi: str
    license: str
    citation: str
    original_labels: dict[str, str]
    canonical_label_mapping: dict[str, int]
    zip_filename: str
    extract_subdir: str
    limitations: str


DATASET_SPECS: tuple[DatasetSpec, ...] = (
    DatasetSpec(
        key="sms_spam",
        name="UCI SMS Spam Collection",
        source_page="https://archive.ics.uci.edu/dataset/228/sms+spam+collection",
        download_url="https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip",
        doi="https://doi.org/10.24432/C5CC84",
        license="CC BY 4.0",
        citation="Almeida, T. & Hidalgo, J. (2011). SMS Spam Collection. UCI ML Repository.",
        original_labels={"ham": "legitimate SMS", "spam": "unsolicited/promotional/scam SMS"},
        canonical_label_mapping={"ham": 0, "spam": 1},
        zip_filename="sms_spam_collection.zip",
        extract_subdir="sms_spam",
        limitations=(
            "Collected around 2011; English-only; 'spam' includes commercial marketing as well as "
            "scams and does not cover modern UPI, crypto, or AI-generated phishing messages."
        ),
    ),
    DatasetSpec(
        key="phiusiil_urls",
        name="UCI PhiUSIIL Phishing URL Dataset",
        source_page="https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
        download_url="https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip",
        doi="https://doi.org/10.1016/j.cose.2023.103545",
        license="CC BY 4.0",
        citation="Prasad, A. & Chandra, S. (2024). PhiUSIIL Phishing URL Dataset. Computers & Security / UCI ML Repository.",
        original_labels={"1": "legitimate URL", "0": "phishing URL"},
        canonical_label_mapping={"1": 0, "0": 1},
        zip_filename="phiusiil_phishing_url_dataset.zip",
        extract_subdir="phiusiil",
        limitations=(
            "Original dataset contains webpage-source features which this project intentionally "
            "ignores to remain strictly offline. Raw URLs exhibit strong HTTPS skew between "
            "legitimate and phishing classes; HTTPS-only and no-HTTPS ablations must be checked."
        ),
    ),
)


def safe_extract_zip(zip_path: Path, target_dir: Path) -> list[str]:
    """Extract ZIP members while blocking path traversal (Zip-Slip) and symlinks."""
    target_dir.mkdir(parents=True, exist_ok=True)
    resolved_root = target_dir.resolve()
    extracted: list[str] = []

    with zipfile.ZipFile(zip_path, "r") as archive:
        for member in archive.infolist():
            # Skip directories and reject symlinks (Unix mode 0120000).
            if member.is_dir():
                continue
            unix_mode = member.external_attr >> 16
            if (unix_mode & 0o170000) == 0o120000:
                raise ValueError(f"Refusing to extract symlink from archive: {member.filename}")
            destination = (resolved_root / member.filename).resolve()
            if resolved_root not in destination.parents and destination != resolved_root:
                raise ValueError(f"Refusing path traversal entry in archive: {member.filename}")
            destination.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member, "r") as src, destination.open("wb") as dst:
                dst.write(src.read())
            extracted.append(str(destination.relative_to(resolved_root)))

    return sorted(extracted)


def download_dataset(spec: DatasetSpec, timeout: int = 120) -> Path:
    """Download a single UCI dataset archive over HTTPS and write provenance JSON."""
    if not spec.download_url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS download URL: {spec.download_url}")

    RAW_DIR.mkdir(parents=True, exist_ok=True)
    PROVENANCE_DIR.mkdir(parents=True, exist_ok=True)

    zip_path = RAW_DIR / spec.zip_filename
    extract_dir = RAW_DIR / spec.extract_subdir

    req = urllib.request.Request(spec.download_url, headers={"User-Agent": "AI-Personal-Security-Assistant/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as response, zip_path.open("wb") as dst:
        while True:
            chunk = response.read(65_536)
            if not chunk:
                break
            dst.write(chunk)

    archive_sha256 = _sha256_file(zip_path)
    extracted_files = safe_extract_zip(zip_path, extract_dir)

    provenance = {
        **asdict(spec),
        "retrieved_at_utc": datetime.now(UTC).isoformat(),
        "archive_size_bytes": zip_path.stat().st_size,
        "archive_sha256": archive_sha256,
        "extracted_files": extracted_files,
        "extracted_file_sha256": {
            rel: _sha256_file(extract_dir / rel) for rel in extracted_files
        },
    }
    provenance_path = PROVENANCE_DIR / f"{spec.key}.json"
    provenance_path.write_text(json.dumps(provenance, indent=2), encoding="utf-8")
    return provenance_path


def main() -> None:
    for spec in DATASET_SPECS:
        print(f"Downloading {spec.name} from {spec.download_url} ...")
        prov_path = download_dataset(spec)
        print(f"  Saved provenance: {prov_path}")


if __name__ == "__main__":
    main()

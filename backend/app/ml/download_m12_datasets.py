r"""Safe downloader for Module 12 modern SMS datasets (IMC25 smishing + benign transactional).

Downloads strictly static CSV files over HTTPS — never executes downloaded scripts or visits URLs:
1. ``reportsmishing/Smishing-Dataset-IMC25`` (ACM IMC 2025, CC BY 4.0):
   ``final_dataset_output.csv`` (~9.5 MB, 33,869 real user-reported smishing messages, 22,078 English).
2. ``gandharvbakshi/SMS-dataset-sample-10k`` (MIT):
   ``sample_10k.csv`` (~1.0 MB, 10,000 SMS; ONLY ``is_phishing_original == False`` benign rows are
   used downstream because audit found noisy URL-heuristic labels on Practo/PVR receipts in the
   ``True`` class).

Usage (from backend/ directory):
    python -m app.ml.download_m12_datasets
"""

import hashlib
import json
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
RAW_M12_DIR = PROJECT_ROOT / "datasets" / "raw" / "m12"
PROVENANCE_DIR = PROJECT_ROOT / "datasets" / "provenance"

IMC25_CSV_URL = (
    "https://raw.githubusercontent.com/reportsmishing/Smishing-Dataset-IMC25/main/dataset/final_dataset_output.csv"
)
HF_SAMPLE_10K_URL = (
    "https://huggingface.co/datasets/gandharvbakshi/SMS-dataset-sample-10k/resolve/main/sample_10k.csv"
)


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
    RAW_M12_DIR.mkdir(parents=True, exist_ok=True)
    PROVENANCE_DIR.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.now(UTC).isoformat()

    imc_path = RAW_M12_DIR / "imc25_smishing.csv"
    imc_sha = _download_https(IMC25_CSV_URL, imc_path)
    imc_prov = {
        "key": "imc25_smishing",
        "name": "Smishing-Dataset-IMC25 (ACM IMC 2025)",
        "source_page": "https://github.com/reportsmishing/Smishing-Dataset-IMC25",
        "download_url": IMC25_CSV_URL,
        "license": "CC BY 4.0",
        "retrieved_at_utc": now_iso,
        "sha256": imc_sha,
        "size_bytes": imc_path.stat().st_size,
        "usage_note": (
            "English rows only; smishing placeholders (<URL>, <PHONE_NUMBER>, <DATE_TIME>, <NAMED_ENTITY>) "
            "are normalized and tested with an explicit no-token ablation."
        ),
        "canonical_label_mapping": {"smishing": 1},
    }
    (PROVENANCE_DIR / "imc25_smishing.json").write_text(json.dumps(imc_prov, indent=2), encoding="utf-8")

    s10k_path = RAW_M12_DIR / "hf_sample_10k.csv"
    s10k_sha = _download_https(HF_SAMPLE_10K_URL, s10k_path)
    s10k_prov = {
        "key": "hf_sms_sample_10k_benign",
        "name": "SMS-dataset-sample-10k (Hugging Face preview, benign transactional subset)",
        "source_page": "https://huggingface.co/datasets/gandharvbakshi/SMS-dataset-sample-10k",
        "download_url": HF_SAMPLE_10K_URL,
        "license": "MIT",
        "retrieved_at_utc": now_iso,
        "sha256": s10k_sha,
        "size_bytes": s10k_path.stat().st_size,
        "usage_note": (
            "Synthetic + labeled Indian SMS preview. Audit discovered noisy URL-heuristic labels on "
            "legitimate Practo/PVR messages in is_phishing_original=True; therefore ONLY "
            "is_phishing_original=False rows are used, and duplicates vs UCI SMS Spam are removed."
        ),
        "canonical_label_mapping": {"is_phishing_original=False": 0},
    }
    (PROVENANCE_DIR / "hf_sms_sample_10k.json").write_text(json.dumps(s10k_prov, indent=2), encoding="utf-8")

    summary = {"imc25_sha256": imc_sha, "hf_sample_10k_sha256": s10k_sha}
    print("M12_DATASETS_DOWNLOADED_OK")
    print(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    download_all()

import hashlib
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlparse

import numpy as np
import pandas as pd
import tldextract
from sklearn.model_selection import StratifiedGroupKFold

_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    fallback_to_snapshot=True,
)

# Canonical project binary convention:
#   0 = legitimate / benign
#   1 = malicious (phishing URL or scam/spam message)
PHIUSIIL_LABEL_MAP: dict[int, int] = {
    1: 0,  # UCI PhiUSIIL uses 1 = legitimate
    0: 1,  # UCI PhiUSIIL uses 0 = phishing
}

SMS_SPAM_LABEL_MAP: dict[str, int] = {
    "ham": 0,
    "spam": 1,
}

_URL_RE = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)
_DIGITS_RE = re.compile(r"\d+")
_WS_RE = re.compile(r"\s+")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


@dataclass(frozen=True)
class DataCleaningReport:
    dataset_name: str
    total_raw_rows: int
    dropped_missing: int
    dropped_invalid_label: int
    dropped_corrupt: int
    dropped_duplicates: int
    final_rows: int
    class_distribution: dict[str, int]


def normalize_url_label(raw_label: object, label_map: dict[int, int] = PHIUSIIL_LABEL_MAP) -> int | None:
    """Map an explicit dataset URL label to canonical binary (0=legitimate, 1=phishing)."""
    if raw_label is None or (isinstance(raw_label, float) and np.isnan(raw_label)):
        return None
    try:
        key = int(raw_label)
    except (TypeError, ValueError):
        return None
    return label_map.get(key)


def normalize_message_label(raw_label: object, label_map: dict[str, int] = SMS_SPAM_LABEL_MAP) -> int | None:
    """Map an explicit dataset message label to canonical binary (0=ham, 1=spam/scam)."""
    if raw_label is None or not isinstance(raw_label, str):
        return None
    cleaned = raw_label.strip().lower()
    return label_map.get(cleaned)


def canonicalize_url(url: str) -> str:
    """Normalize a URL string strictly for deduplication without network access."""
    candidate = _CTRL_RE.sub("", url.strip())
    if not candidate:
        return ""
    if "://" not in candidate:
        candidate = "http://" + candidate
    try:
        parsed = urlparse(candidate)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        return candidate.lower()
    if not host:
        return candidate.lower()
    default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    port_part = f":{port}" if port is not None and not default_port else ""
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{scheme}://{host}{port_part}{path}{query}"


def extract_url_group_key(url: str) -> str:
    """Return the registered domain (eTLD+1) or host for leakage-free domain grouping."""
    candidate = url.strip()
    if "://" not in candidate:
        candidate = "http://" + candidate
    try:
        host = (urlparse(candidate).hostname or "").lower().rstrip(".")
    except ValueError:
        return hashlib.sha256(candidate.lower().encode("utf-8")).hexdigest()[:16]
    if not host:
        return hashlib.sha256(candidate.lower().encode("utf-8")).hexdigest()[:16]
    extracted = _EXTRACTOR(host)
    if extracted.suffix:
        return extracted.top_domain_under_public_suffix or f"{extracted.domain}.{extracted.suffix}"
    return host


def normalize_message_for_dedup(text: str) -> str:
    """Normalize message text for exact duplicate and near-duplicate grouping."""
    cleaned = _CTRL_RE.sub(" ", text).lower()
    cleaned = _WS_RE.sub(" ", cleaned).strip()
    return cleaned


def extract_message_group_key(text: str) -> str:
    """Create a near-duplicate template group key so variants stay in one split."""
    normalized = normalize_message_for_dedup(text)
    templated = _URL_RE.sub(" <url> ", normalized)
    templated = _DIGITS_RE.sub(" <num> ", templated)
    templated = re.sub(r"[^\w\s<>]", "", templated)
    templated = _WS_RE.sub(" ", templated).strip()
    if not templated:
        templated = normalized
    return hashlib.sha256(templated.encode("utf-8")).hexdigest()[:16]


def compute_class_distribution(labels: Iterable[int]) -> dict[str, int]:
    counts = Counter(int(lbl) for lbl in labels)
    return {
        "legitimate_0": counts.get(0, 0),
        "malicious_1": counts.get(1, 0),
    }


def prepare_url_dataset(
    df: pd.DataFrame,
    url_col: str = "URL",
    label_col: str = "label",
    label_map: dict[int, int] = PHIUSIIL_LABEL_MAP,
    dataset_name: str = "url_dataset",
) -> tuple[pd.DataFrame, DataCleaningReport]:
    """Validate, clean, normalize labels, deduplicate, and group URL records."""
    if url_col not in df.columns or label_col not in df.columns:
        raise ValueError(f"Missing required columns: expected '{url_col}' and '{label_col}'.")

    total = len(df)
    dropped_missing = 0
    dropped_invalid_label = 0
    dropped_corrupt = 0
    dropped_duplicates = 0

    seen: set[str] = set()
    rows: list[dict[str, object]] = []

    for raw_url, raw_label in zip(df[url_col].tolist(), df[label_col].tolist(), strict=True):
        if raw_url is None or (isinstance(raw_url, float) and np.isnan(raw_url)):
            dropped_missing += 1
            continue
        if not isinstance(raw_url, str):
            dropped_corrupt += 1
            continue
        url = _CTRL_RE.sub("", raw_url).strip()
        if not url or len(url) > 4096:
            dropped_corrupt += 1
            continue

        label = normalize_url_label(raw_label, label_map=label_map)
        if label is None:
            dropped_invalid_label += 1
            continue

        canon = canonicalize_url(url)
        if canon in seen:
            dropped_duplicates += 1
            continue
        seen.add(canon)

        rows.append(
            {
                "url": url,
                "label": label,
                "group": extract_url_group_key(url),
            }
        )

    cleaned = pd.DataFrame(rows, columns=["url", "label", "group"])
    if not cleaned.empty:
        cleaned["label"] = cleaned["label"].astype(int)

    report = DataCleaningReport(
        dataset_name=dataset_name,
        total_raw_rows=total,
        dropped_missing=dropped_missing,
        dropped_invalid_label=dropped_invalid_label,
        dropped_corrupt=dropped_corrupt,
        dropped_duplicates=dropped_duplicates,
        final_rows=len(cleaned),
        class_distribution=compute_class_distribution(cleaned["label"]) if not cleaned.empty else {"legitimate_0": 0, "malicious_1": 0},
    )
    return cleaned, report


def prepare_message_dataset(
    df: pd.DataFrame,
    text_col: str = "message",
    label_col: str = "label",
    label_map: dict[str, int] = SMS_SPAM_LABEL_MAP,
    dataset_name: str = "message_dataset",
) -> tuple[pd.DataFrame, DataCleaningReport]:
    """Validate, clean, normalize labels, deduplicate, and group message records."""
    if text_col not in df.columns or label_col not in df.columns:
        raise ValueError(f"Missing required columns: expected '{text_col}' and '{label_col}'.")

    total = len(df)
    dropped_missing = 0
    dropped_invalid_label = 0
    dropped_corrupt = 0
    dropped_duplicates = 0

    seen: set[str] = set()
    rows: list[dict[str, object]] = []

    for raw_text, raw_label in zip(df[text_col].tolist(), df[label_col].tolist(), strict=True):
        if raw_text is None or (isinstance(raw_text, float) and np.isnan(raw_text)):
            dropped_missing += 1
            continue
        if not isinstance(raw_text, str):
            dropped_corrupt += 1
            continue
        text = _CTRL_RE.sub(" ", raw_text).strip()
        if len(text) < 2 or len(text) > 10_000:
            dropped_corrupt += 1
            continue

        label = normalize_message_label(raw_label, label_map=label_map)
        if label is None:
            dropped_invalid_label += 1
            continue

        dedup_key = normalize_message_for_dedup(text)
        if dedup_key in seen:
            dropped_duplicates += 1
            continue
        seen.add(dedup_key)

        rows.append(
            {
                "message": text,
                "label": label,
                "group": extract_message_group_key(text),
            }
        )

    cleaned = pd.DataFrame(rows, columns=["message", "label", "group"])
    if not cleaned.empty:
        cleaned["label"] = cleaned["label"].astype(int)

    report = DataCleaningReport(
        dataset_name=dataset_name,
        total_raw_rows=total,
        dropped_missing=dropped_missing,
        dropped_invalid_label=dropped_invalid_label,
        dropped_corrupt=dropped_corrupt,
        dropped_duplicates=dropped_duplicates,
        final_rows=len(cleaned),
        class_distribution=compute_class_distribution(cleaned["label"]) if not cleaned.empty else {"legitimate_0": 0, "malicious_1": 0},
    )
    return cleaned, report


def grouped_train_val_test_split(
    df: pd.DataFrame,
    label_col: str = "label",
    group_col: str = "group",
    seed: int = 42,
    n_splits_outer: int = 5,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Deterministic ~64% train / ~16% val / ~20% test grouped stratified split.

    Uses ``StratifiedGroupKFold`` twice so that:
    - Class balance is preserved across splits.
    - No ``group`` value (domain or near-duplicate message template) crosses splits.
    - The held-out test set is completely isolated before any validation or tuning.
    """
    if len(df) < n_splits_outer:
        raise ValueError("Dataset is too small for the requested number of folds.")

    X = np.arange(len(df))
    y = df[label_col].to_numpy()
    groups = df[group_col].to_numpy()

    outer = StratifiedGroupKFold(n_splits=n_splits_outer, shuffle=True, random_state=seed)
    train_val_idx, test_idx = next(outer.split(X, y, groups))

    train_val_df = df.iloc[train_val_idx].reset_index(drop=True)
    test_df = df.iloc[test_idx].reset_index(drop=True)

    inner = StratifiedGroupKFold(n_splits=n_splits_outer, shuffle=True, random_state=seed + 1)
    inner_train_idx, val_idx = next(
        inner.split(
            np.arange(len(train_val_df)),
            train_val_df[label_col].to_numpy(),
            train_val_df[group_col].to_numpy(),
        )
    )

    train_df = train_val_df.iloc[inner_train_idx].reset_index(drop=True)
    val_df = train_val_df.iloc[val_idx].reset_index(drop=True)

    # Hard assertion guarding against any group leakage.
    g_train = set(train_df[group_col])
    g_val = set(val_df[group_col])
    g_test = set(test_df[group_col])
    if (g_train & g_val) or (g_train & g_test) or (g_val & g_test):
        raise AssertionError("Group leakage detected across train/validation/test splits.")

    return train_df, val_df, test_df

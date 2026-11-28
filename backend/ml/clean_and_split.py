"""Data cleaning, normalization, leakage checking, and splitting pipeline.

Produces clean, leakage-free train/validation/test datasets for both:
1. URL classification (domain-aware GroupShuffleSplit on registered domain)
2. Message classification (stratified train/val/test split after deduplication)
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import pandas as pd
from sklearn.model_selection import GroupShuffleSplit, train_test_split

from app.services.url_analyzer import extract_domain_structure

BACKEND_ROOT = Path(__file__).resolve().parents[1]
RAW_DATA_DIR = BACKEND_ROOT / "data" / "raw"
PROCESSED_DATA_DIR = BACKEND_ROOT / "data" / "processed"

URL_LABEL_MAP: dict[str, str] = {
    "legitimate": "legitimate",
    "benign": "legitimate",
    "safe": "legitimate",
    "0": "legitimate",
    "phishing": "phishing",
    "malicious": "phishing",
    "1": "phishing",
}

MESSAGE_LABEL_MAP: dict[str, str] = {
    "ham": "ham",
    "legitimate": "ham",
    "spam": "spam",
    "smishing": "phishing",
    "phishing": "phishing",
}


def normalize_url_text(raw_url: str) -> str:
    """Normalize URL string without modifying path/query semantics."""
    cleaned = str(raw_url).strip()
    if not cleaned:
        return ""
    if "://" not in cleaned:
        cleaned = f"http://{cleaned}"
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return ""
    if not parsed.netloc:
        return ""
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path or "/"
    return urlunparse((scheme, netloc, path, parsed.params, parsed.query, ""))


def extract_domain_group(normalized_url: str) -> str:
    """Extract registered domain (or hostname fallback) for group splitting."""
    parsed = urlparse(normalized_url)
    hostname = (parsed.hostname or "").lower().strip(".")
    if not hostname:
        return normalized_url
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False
    try:
        struct = extract_domain_structure(hostname, is_ip)
        return (struct.registered_domain or hostname).lower()
    except ValueError:
        return hostname


def normalize_message_text(text: str) -> str:
    """Collapse repeated whitespace for deduplication while keeping case/tokens."""
    return re.sub(r"\s+", " ", str(text)).strip()


def clean_url_dataframe(df: pd.DataFrame) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Clean, normalize, and deduplicate a raw URL dataframe."""
    initial_count = len(df)
    label_col = "status" if "status" in df.columns else "label"

    work = df[["url", label_col]].copy()
    work = work.dropna(subset=["url", label_col])
    after_dropna = len(work)

    work["normalized_url"] = work["url"].astype(str).map(normalize_url_text)
    work["label"] = work[label_col].astype(str).str.strip().str.lower().map(URL_LABEL_MAP)
    work = work[(work["normalized_url"] != "") & work["label"].notna()].copy()
    after_valid = len(work)

    # Drop exact normalized URLs that have conflicting labels across sources
    label_nunique = work.groupby("normalized_url")["label"].nunique()
    conflicting_urls = set(label_nunique[label_nunique > 1].index)
    if conflicting_urls:
        work = work[~work["normalized_url"].isin(conflicting_urls)].copy()
    after_conflict_drop = len(work)

    work = work.drop_duplicates(subset=["normalized_url"], keep="first").reset_index(drop=True)
    after_dedup = len(work)

    work["domain_group"] = work["normalized_url"].map(extract_domain_group)

    stats = {
        "initial_rows": initial_count,
        "after_missing_drop": after_dropna,
        "after_valid_url_and_label": after_valid,
        "conflicting_label_urls_removed": len(conflicting_urls),
        "after_conflict_drop": after_conflict_drop,
        "duplicates_removed": after_conflict_drop - after_dedup,
        "final_clean_rows": after_dedup,
        "unique_domain_groups": int(work["domain_group"].nunique()),
        "class_distribution": {
            str(k): int(v) for k, v in work["label"].value_counts().items()
        },
    }
    return work[["normalized_url", "domain_group", "label"]].rename(
        columns={"normalized_url": "url"}
    ), stats


def clean_message_dataframe(df: pd.DataFrame) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Clean, normalize, and deduplicate a raw SMS/message dataframe."""
    initial_count = len(df)
    label_col = "LABEL" if "LABEL" in df.columns else "label"
    text_col = "TEXT" if "TEXT" in df.columns else "text"

    work = df[[text_col, label_col]].copy()
    work = work.dropna(subset=[text_col, label_col])
    after_dropna = len(work)

    work["text"] = work[text_col].astype(str).map(normalize_message_text)
    work["dedup_key"] = work["text"].str.lower()
    work["label"] = work[label_col].astype(str).str.strip().str.lower().map(MESSAGE_LABEL_MAP)
    work = work[(work["text"] != "") & work["label"].notna()].copy()
    after_valid = len(work)

    label_nunique = work.groupby("dedup_key")["label"].nunique()
    conflicting_texts = set(label_nunique[label_nunique > 1].index)
    if conflicting_texts:
        work = work[~work["dedup_key"].isin(conflicting_texts)].copy()
    after_conflict_drop = len(work)

    work = work.drop_duplicates(subset=["dedup_key"], keep="first").reset_index(drop=True)
    after_dedup = len(work)

    stats = {
        "initial_rows": initial_count,
        "after_missing_drop": after_dropna,
        "after_valid_text_and_label": after_valid,
        "conflicting_label_texts_removed": len(conflicting_texts),
        "after_conflict_drop": after_conflict_drop,
        "duplicates_removed": after_conflict_drop - after_dedup,
        "final_clean_rows": after_dedup,
        "class_distribution": {
            str(k): int(v) for k, v in work["label"].value_counts().items()
        },
    }
    return work[["text", "label"]], stats


def split_urls_domain_aware(
    df: pd.DataFrame,
    *,
    random_state: int = 42,
    test_size: float = 0.15,
    val_size: float = 0.15,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Split URL dataframe into train/val/test with zero domain-group overlap."""
    gss_test = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=random_state)
    train_val_idx, test_idx = next(gss_test.split(df, df["label"], groups=df["domain_group"]))
    train_val_df = df.iloc[train_val_idx].reset_index(drop=True)
    test_df = df.iloc[test_idx].reset_index(drop=True)

    relative_val = val_size / (1.0 - test_size)
    gss_val = GroupShuffleSplit(n_splits=1, test_size=relative_val, random_state=random_state)
    train_idx, val_idx = next(
        gss_val.split(train_val_df, train_val_df["label"], groups=train_val_df["domain_group"])
    )
    train_df = train_val_df.iloc[train_idx].reset_index(drop=True)
    val_df = train_val_df.iloc[val_idx].reset_index(drop=True)

    leakage = verify_url_no_leakage(train_df, val_df, test_df)
    if any(v > 0 for v in leakage.values()):
        raise RuntimeError(f"URL leakage detected after domain-aware split: {leakage}")

    summary = {
        "split_sizes": {
            "train": len(train_df),
            "val": len(val_df),
            "test": len(test_df),
        },
        "class_distributions": {
            "train": {str(k): int(v) for k, v in train_df["label"].value_counts().items()},
            "val": {str(k): int(v) for k, v in val_df["label"].value_counts().items()},
            "test": {str(k): int(v) for k, v in test_df["label"].value_counts().items()},
        },
        "leakage_checks": leakage,
    }
    return train_df, val_df, test_df, summary


def split_messages_stratified(
    df: pd.DataFrame,
    *,
    random_state: int = 42,
    test_size: float = 0.15,
    val_size: float = 0.15,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Split deduplicated message dataframe with stratification on label."""
    train_val_df, test_df = train_test_split(
        df,
        test_size=test_size,
        random_state=random_state,
        stratify=df["label"],
    )
    relative_val = val_size / (1.0 - test_size)
    train_df, val_df = train_test_split(
        train_val_df,
        test_size=relative_val,
        random_state=random_state,
        stratify=train_val_df["label"],
    )
    train_df = train_df.reset_index(drop=True)
    val_df = val_df.reset_index(drop=True)
    test_df = test_df.reset_index(drop=True)

    leakage = verify_message_no_leakage(train_df, val_df, test_df)
    if any(v > 0 for v in leakage.values()):
        raise RuntimeError(f"Message leakage detected after split: {leakage}")

    summary = {
        "split_sizes": {
            "train": len(train_df),
            "val": len(val_df),
            "test": len(test_df),
        },
        "class_distributions": {
            "train": {str(k): int(v) for k, v in train_df["label"].value_counts().items()},
            "val": {str(k): int(v) for k, v in val_df["label"].value_counts().items()},
            "test": {str(k): int(v) for k, v in test_df["label"].value_counts().items()},
        },
        "leakage_checks": leakage,
    }
    return train_df, val_df, test_df, summary


def verify_url_no_leakage(
    train_df: pd.DataFrame, val_df: pd.DataFrame, test_df: pd.DataFrame
) -> dict[str, int]:
    """Check zero exact URL overlap and zero domain-group overlap across splits."""
    tr_u, va_u, te_u = set(train_df["url"]), set(val_df["url"]), set(test_df["url"])
    tr_d = set(train_df["domain_group"])
    va_d = set(val_df["domain_group"])
    te_d = set(test_df["domain_group"])
    return {
        "exact_url_train_val_overlap": len(tr_u & va_u),
        "exact_url_train_test_overlap": len(tr_u & te_u),
        "exact_url_val_test_overlap": len(va_u & te_u),
        "domain_train_val_overlap": len(tr_d & va_d),
        "domain_train_test_overlap": len(tr_d & te_d),
        "domain_val_test_overlap": len(va_d & te_d),
    }


def verify_message_no_leakage(
    train_df: pd.DataFrame, val_df: pd.DataFrame, test_df: pd.DataFrame
) -> dict[str, int]:
    """Check zero case-insensitive message text overlap across splits."""
    tr_t = set(train_df["text"].str.lower())
    va_t = set(val_df["text"].str.lower())
    te_t = set(test_df["text"].str.lower())
    return {
        "text_train_val_overlap": len(tr_t & va_t),
        "text_train_test_overlap": len(tr_t & te_t),
        "text_val_test_overlap": len(va_t & te_t),
    }


def run_cleaning_pipeline(
    raw_dir: Path = RAW_DATA_DIR,
    processed_dir: Path = PROCESSED_DATA_DIR,
    random_state: int = 42,
) -> dict[str, Any]:
    """Clean raw URL and message datasets and write train/val/test parquet splits."""
    processed_dir.mkdir(parents=True, exist_ok=True)

    url_raw = pd.concat(
        [
            pd.read_parquet(raw_dir / "Training.parquet"),
            pd.read_parquet(raw_dir / "Testing.parquet"),
        ],
        ignore_index=True,
    )
    url_clean, url_clean_stats = clean_url_dataframe(url_raw)
    url_train, url_val, url_test, url_split_stats = split_urls_domain_aware(
        url_clean, random_state=random_state
    )
    url_train.to_parquet(processed_dir / "url_train.parquet", index=False)
    url_val.to_parquet(processed_dir / "url_val.parquet", index=False)
    url_test.to_parquet(processed_dir / "url_test.parquet", index=False)

    msg_raw = pd.read_csv(raw_dir / "Dataset_5971.csv")
    msg_clean, msg_clean_stats = clean_message_dataframe(msg_raw)
    msg_train, msg_val, msg_test, msg_split_stats = split_messages_stratified(
        msg_clean, random_state=random_state
    )
    msg_train.to_parquet(processed_dir / "msg_train.parquet", index=False)
    msg_val.to_parquet(processed_dir / "msg_val.parquet", index=False)
    msg_test.to_parquet(processed_dir / "msg_test.parquet", index=False)

    report: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(),
        "random_state": random_state,
        "url_pipeline": {
            "cleaning": url_clean_stats,
            "splitting": url_split_stats,
        },
        "message_pipeline": {
            "cleaning": msg_clean_stats,
            "splitting": msg_split_stats,
        },
    }
    (processed_dir / "cleaning_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Clean and split PhishGuard datasets.")
    parser.add_argument("--raw-dir", type=Path, default=RAW_DATA_DIR)
    parser.add_argument("--processed-dir", type=Path, default=PROCESSED_DATA_DIR)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    report = run_cleaning_pipeline(
        raw_dir=args.raw_dir, processed_dir=args.processed_dir, random_state=args.seed
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

"""Dataset acquisition and manifest generation for PhishGuard AI.

Validates raw URL Parquet files and SMS/Smishing CSV files placed in
`backend/data/raw/` (or supplied via CLI/arguments), computes SHA-256 checksums,
records class distributions, and outputs `dataset_manifest.json` with dataset
attribution, license notes, and manual download instructions.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pandas as pd

BACKEND_ROOT = Path(__file__).resolve().parents[1]
RAW_DATA_DIR = BACKEND_ROOT / "data" / "raw"
DEFAULT_MANIFEST_PATH = RAW_DATA_DIR / "dataset_manifest.json"


@dataclass(frozen=True)
class DatasetRecord:
    """Metadata record for an ingested raw dataset file."""

    name: str
    filename: str
    task: str
    original_source: str
    license: str
    num_records: int
    columns: list[str]
    label_column: str
    label_definitions: dict[str, str]
    raw_class_distribution: dict[str, int]
    sha256: str
    manual_download_instructions: str


def _sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest for a file without loading it all at once."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inspect_url_parquet(path: Path, split_hint: str) -> DatasetRecord:
    """Inspect a URL Parquet dataset and return structured metadata."""
    if not path.exists():
        raise FileNotFoundError(
            f"Missing URL dataset at {path}. Download the Phishing Websites URL "
            "Parquet dataset from Kaggle and place it in backend/data/raw/."
        )

    df = pd.read_parquet(path)
    label_col = "status" if "status" in df.columns else "label"
    if "url" not in df.columns or label_col not in df.columns:
        raise ValueError(f"Expected 'url' and '{label_col}' columns in {path}")

    dist = {str(k): int(v) for k, v in df[label_col].value_counts(dropna=False).items()}
    return DatasetRecord(
        name=f"Phishing Websites URL Dataset ({split_hint})",
        filename=path.name,
        task="url_classification",
        original_source=(
            "Kaggle / Mendeley Phishing Websites Dataset (Web page & URL features, "
            "Training.parquet & Testing.parquet)"
        ),
        license="CC BY 4.0 / Public Research Dataset (verify Kaggle dataset page)",
        num_records=len(df),
        columns=[str(c) for c in df.columns],
        label_column=label_col,
        label_definitions={
            "legitimate": "Benign/legitimate website URL",
            "phishing": "Phishing or malicious credential-harvesting URL",
        },
        raw_class_distribution=dist,
        sha256=_sha256_file(path),
        manual_download_instructions=(
            "1. Sign in to Kaggle (do NOT upload private project data).\n"
            "2. Download the Phishing Websites Dataset (Training.parquet & Testing.parquet).\n"
            "3. Place Training.parquet and Testing.parquet into backend/data/raw/."
        ),
    )


def inspect_sms_csv(path: Path) -> DatasetRecord:
    """Inspect the SMS/Smishing CSV dataset and return structured metadata."""
    if not path.exists():
        raise FileNotFoundError(
            f"Missing SMS dataset at {path}. Download Dataset_5971.csv (SMS Phishing "
            "Dataset) from Kaggle/Mendeley and place it in backend/data/raw/."
        )

    df = pd.read_csv(path)
    if "LABEL" not in df.columns or "TEXT" not in df.columns:
        raise ValueError(f"Expected 'LABEL' and 'TEXT' columns in {path}")

    dist = {str(k): int(v) for k, v in df["LABEL"].value_counts(dropna=False).items()}
    return DatasetRecord(
        name="SMS Phishing (Smishing) Dataset (Dataset_5971.csv)",
        filename=path.name,
        task="message_classification",
        original_source=(
            "Mendeley Data / Kaggle SMS Phishing Dataset for Machine Learning "
            "(Mishra & Soni, Dataset_5971.csv)"
        ),
        license="CC BY 4.0 (Mendeley Data / Kaggle public release)",
        num_records=len(df),
        columns=[str(c) for c in df.columns],
        label_column="LABEL",
        label_definitions={
            "ham": "Legitimate / benign SMS message",
            "spam": "Unsolicited promotional or commercial spam message (spam/Spam)",
            "phishing": "Smishing / phishing SMS attempting credential, OTP, or financial theft (Smishing/smishing)",
        },
        raw_class_distribution=dist,
        sha256=_sha256_file(path),
        manual_download_instructions=(
            "1. Download 'SMS Phishing Dataset for Machine Learning' (Dataset_5971.csv) "
            "from Mendeley Data or Kaggle.\n"
            "2. Place Dataset_5971.csv into backend/data/raw/Dataset_5971.csv."
        ),
    )


def ingest_datasets(
    raw_dir: Path = RAW_DATA_DIR,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
) -> dict[str, Any]:
    """Validate raw datasets in `raw_dir` and write `dataset_manifest.json`."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    url_train = inspect_url_parquet(raw_dir / "Training.parquet", "Training")
    url_test = inspect_url_parquet(raw_dir / "Testing.parquet", "Testing")
    sms_csv = inspect_sms_csv(raw_dir / "Dataset_5971.csv")

    manifest: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(),
        "raw_dir": str(raw_dir),
        "datasets": [
            asdict(url_train),
            asdict(url_test),
            asdict(sms_csv),
        ],
        "summary": {
            "total_url_raw_records": url_train.num_records + url_test.num_records,
            "total_message_raw_records": sms_csv.num_records,
        },
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest and validate PhishGuard raw datasets.")
    parser.add_argument("--raw-dir", type=Path, default=RAW_DATA_DIR)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    args = parser.parse_args()
    manifest = ingest_datasets(raw_dir=args.raw_dir, manifest_path=args.manifest)
    print(json.dumps(manifest["summary"], indent=2))


if __name__ == "__main__":
    main()

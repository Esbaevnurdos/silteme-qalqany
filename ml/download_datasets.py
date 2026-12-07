"""Download and normalize real public labeled datasets for URL and Email phishing detection.

Sources:
1. URL dataset: ealvaradob/phishing-dataset (Hugging Face — compiled PhishTank, OpenPhish,
   and real crawled legitimate web URLs with full paths and queries).
   Direct file: https://huggingface.co/datasets/ealvaradob/phishing-dataset/resolve/main/urls.json
   Standard binary labels: 1 = phishing, 0 = legitimate.

2. Email dataset: Phishing Email Dataset (Enron, SpamAssassin, Nazario, Ling-Spam compilation)
   Direct CSV: https://huggingface.co/datasets/sahith002/phishing-email-dataset/resolve/main/Phishing_Email.csv
   Normalizes 'Phishing Email' -> 1, 'Safe Email' -> 0.
"""

from __future__ import annotations

import csv
import io
import json
import sys
import urllib.request
from pathlib import Path

import pandas as pd

RAW_DIR = Path(__file__).resolve().parent / "raw_data"

URL_DATASET_JSON = (
    "https://huggingface.co/datasets/ealvaradob/phishing-dataset/resolve/main/urls.json"
)
PHISHING_EMAIL_CSV_URL = (
    "https://huggingface.co/datasets/sahith002/phishing-email-dataset/resolve/main/Phishing_Email.csv"
)


def _download_bytes(url: str, timeout: int = 120) -> bytes:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "SiltemeQalqany-DatasetDownloader/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def download_url_dataset(output_csv: Path, max_rows: int = 50000) -> Path:
    print(f"Downloading real phishing URL dataset from {URL_DATASET_JSON} ...")
    raw = _download_bytes(URL_DATASET_JSON)
    records = json.loads(raw.decode("utf-8"))
    df = pd.DataFrame(records)

    text_col = "text" if "text" in df.columns else ("url" if "url" in df.columns else df.columns[0])
    lbl_col = "label" if "label" in df.columns else df.columns[1]

    df = df.dropna(subset=[text_col, lbl_col]).copy()
    df["url"] = df[text_col].astype(str).str.strip()
    df["label"] = df[lbl_col].astype(int)

    # Keep only complete http:// or https:// URLs (do NOT synthesize missing schemes)
    df = df[df["url"].str.lower().str.startswith(("http://", "https://"))].copy()
    df = df.drop_duplicates(subset=["url"])

    # Diagnostics: verify both benign and phishing include real URLs with paths
    benign_with_path = (
        df.loc[df["label"] == 0, "url"]
        .str.replace(r"^https?://[^/]+", "", regex=True)
        .str.len()
        .gt(1)
        .mean()
    )
    phish_with_path = (
        df.loc[df["label"] == 1, "url"]
        .str.replace(r"^https?://[^/]+", "", regex=True)
        .str.len()
        .gt(1)
        .mean()
    )
    print(
        f"Loaded {len(df)} full http(s) URLs "
        f"(benign_with_path={benign_with_path:.2f}, phish_with_path={phish_with_path:.2f})"
    )

    if max_rows and len(df) > max_rows:
        half = max_rows // 2
        pos = df[df["label"] == 1]
        neg = df[df["label"] == 0]
        pos_s = pos.sample(n=min(half, len(pos)), random_state=42)
        neg_s = neg.sample(n=min(half, len(neg)), random_state=42)
        df = pd.concat([pos_s, neg_s], ignore_index=True).sample(frac=1.0, random_state=42)

    out = pd.DataFrame({"url": df["url"], "label": df["label"].astype(int)})
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    out.to_csv(output_csv, index=False, encoding="utf-8")
    print(
        f"Saved normalized URL dataset: {output_csv} "
        f"({len(out)} rows, phishing={int(out['label'].sum())}, benign={int((out['label']==0).sum())})"
    )
    return output_csv


def download_email_dataset(output_csv: Path) -> Path:
    print(f"Downloading Phishing Email Dataset from {PHISHING_EMAIL_CSV_URL} ...")
    raw_csv = _download_bytes(PHISHING_EMAIL_CSV_URL)
    df = pd.read_csv(io.BytesIO(raw_csv))

    text_col = "Email Text" if "Email Text" in df.columns else df.columns[1]
    type_col = "Email Type" if "Email Type" in df.columns else df.columns[2]

    df = df.dropna(subset=[text_col, type_col]).copy()
    df["body"] = df[text_col].astype(str).str.strip()
    df = df[(df["body"].str.len() >= 20) & (df["body"].str.lower() != "empty")].copy()

    def _map_label(val: str) -> int:
        v = str(val).strip().lower()
        return 1 if "phish" in v or v in ("1", "spam", "malicious") else 0

    df["label"] = df[type_col].map(_map_label).astype(int)
    # Dataset combines subject+body in Email Text; keep subject empty and text in body
    out = pd.DataFrame(
        {
            "subject": "",
            "body": df["body"],
            "label": df["label"],
            "language": "en",
        }
    )
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    out.to_csv(output_csv, index=False, encoding="utf-8", quoting=csv.QUOTE_MINIMAL)
    print(
        f"Saved normalized Email dataset: {output_csv} "
        f"({len(out)} rows, phishing={int(out['label'].sum())}, benign={int((out['label']==0).sum())})"
    )
    return output_csv


def main() -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    try:
        download_url_dataset(RAW_DIR / "urls_real.csv")
    except Exception as exc:
        print(f"Failed to download URL dataset: {exc}", file=sys.stderr)
        sys.exit(1)

    if not (RAW_DIR / "emails_real.csv").exists():
        try:
            download_email_dataset(RAW_DIR / "emails_real.csv")
        except Exception as exc:
            print(f"Failed to download Email dataset: {exc}", file=sys.stderr)
            sys.exit(1)
    else:
        print("Existing emails_real.csv found; keeping it.")


if __name__ == "__main__":
    main()

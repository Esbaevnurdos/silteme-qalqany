"""Train and evaluate both URL and Email phishing models and save combined report."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from ml.generate_fixtures import FIXTURES_DIR, generate_email_fixture, generate_url_fixture
from ml.train_email_model import train_email_model
from ml.train_url_model import train_url_model

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = Path(__file__).resolve().parent / "raw_data"
ARTIFACTS_DIR = BASE_DIR / "artifacts"


def main() -> None:
    parser = argparse.ArgumentParser(description="Train URL and Email models for Сілтеме Қалқаны.")
    parser.add_argument("--url-csv", type=Path, default=None, help="Custom URL dataset CSV")
    parser.add_argument("--email-csv", type=Path, default=None, help="Custom Email dataset CSV")
    parser.add_argument("--url-source", type=str, default=None, help="URL dataset source label")
    parser.add_argument("--email-source", type=str, default=None, help="Email dataset source label")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Force training on bundled synthetic demonstration fixtures",
    )
    args = parser.parse_args()

    # Always ensure synthetic fixtures exist for reproducibility
    if not (FIXTURES_DIR / "urls_demo.csv").exists():
        generate_url_fixture(FIXTURES_DIR / "urls_demo.csv")
    if not (FIXTURES_DIR / "emails_demo.csv").exists():
        generate_email_fixture(FIXTURES_DIR / "emails_demo.csv")

    if args.demo:
        url_csv = FIXTURES_DIR / "urls_demo.csv"
        url_source = "Демонстрациялық синтетикалық URL деректері (ml/fixtures/urls_demo.csv)"
        url_is_demo = True

        email_csv = FIXTURES_DIR / "emails_demo.csv"
        email_source = "Демонстрациялық синтетикалық пошта деректері (ml/fixtures/emails_demo.csv)"
        email_is_demo = True
    else:
        if args.url_csv:
            url_csv = args.url_csv
            url_source = args.url_source or str(args.url_csv.name)
            url_is_demo = False
        elif (RAW_DIR / "urls_real.csv").exists():
            url_csv = RAW_DIR / "urls_real.csv"
            url_source = (
                "Phishing URL Dataset (ealvaradob/phishing-dataset — PhishTank, OpenPhish "
                "және нақты веб-сілтемелер жиынтығы)"
            )
            url_is_demo = False
        else:
            url_csv = FIXTURES_DIR / "urls_demo.csv"
            url_source = "Демонстрациялық синтетикалық URL деректері (ml/fixtures/urls_demo.csv)"
            url_is_demo = True

        if args.email_csv:
            email_csv = args.email_csv
            email_source = args.email_source or str(args.email_csv.name)
            email_is_demo = False
        elif (RAW_DIR / "emails_real.csv").exists():
            email_csv = RAW_DIR / "emails_real.csv"
            email_source = (
                "Phishing Email Dataset (Enron, SpamAssassin, Nazario, Ling-Spam жиынтығы)"
            )
            email_is_demo = False
        else:
            email_csv = FIXTURES_DIR / "emails_demo.csv"
            email_source = "Демонстрациялық синтетикалық пошта деректері (ml/fixtures/emails_demo.csv)"
            email_is_demo = True

    print(f"Training URL model from {url_csv} (demo={url_is_demo}) ...")
    url_eval = train_url_model(
        csv_path=url_csv,
        model_output_path=ARTIFACTS_DIR / "url_model.joblib",
        dataset_source=url_source,
        is_demo_data=url_is_demo,
    )

    print(f"Training Email model from {email_csv} (demo={email_is_demo}) ...")
    email_eval = train_email_model(
        csv_path=email_csv,
        model_output_path=ARTIFACTS_DIR / "email_model.joblib",
        dataset_source=email_source,
        is_demo_data=email_is_demo,
    )

    combined = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "url_model": url_eval,
        "email_model": email_eval,
    }
    report_path = ARTIFACTS_DIR / "evaluation_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(combined, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Saved evaluation report to {report_path}")
    print("URL Test F1 (Model vs Baseline):", url_eval["model_metrics"]["f1"], "vs", url_eval["baseline_metrics"]["f1"])
    print("Email Test F1 (Model vs Baseline):", email_eval["model_metrics"]["f1"], "vs", email_eval["baseline_metrics"]["f1"])


if __name__ == "__main__":
    main()

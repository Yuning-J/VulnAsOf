"""Score the post-release Stage-3 subset month by month (exploratory, added after the results were seen).

CVE volume rose through 2026, so the 73 days after the model's release hold far more CVEs per day
than the months before. This check asks whether the model's paired advantage over the rules holds
in each calendar month of that subset or comes from one of them.
"""
import argparse
from datetime import date
import gzip
import json
from pathlib import Path

from experiments.stage3_inputs import POST_RELEASE
from experiments.stage3_strict_post_release import cohort_summary, read_scored_records
from vulnasof.signals.files import write_json


def month_of(record):
    day = date.fromordinal(record['day'])
    return f'{day.year}-{day.month:02d}'


def monthly_summary(records, first_day):
    """Group scored records published on or after first_day by calendar month and score each group."""
    by_month = {}
    for record in records:
        if record['day'] >= first_day:
            by_month.setdefault(month_of(record), []).append(record)
    summary = {}
    for month in sorted(by_month):
        summary[month] = cohort_summary(by_month[month])
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit', type=Path, default=Path('results/stage3/model_run/per_cve_audit.jsonl.gz'))
    parser.add_argument('--destination', type=Path, default=Path('results/stage3_post_release_months_v1'))
    arguments = parser.parse_args()
    arguments.destination.mkdir(parents=True, exist_ok=False)
    with gzip.open(arguments.audit, 'rt') as handle:
        records = list(read_scored_records(handle))
    summary = monthly_summary(records, POST_RELEASE + 1)
    write_json(arguments.destination / 'summary.json', summary)
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()

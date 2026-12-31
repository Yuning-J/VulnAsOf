"""Run the KEV product audit's model annotator."""
import argparse
import csv
from datetime import datetime, timezone
from decimal import Decimal
import logging
from pathlib import Path
from shlex import quote
import sys

from experiments.kev_truth_audit_model import annotate
from experiments.kev_truth_audit_model_client import AnnotationClient


def utc_now():
    return datetime.now(timezone.utc)


def run_cli(description, input_name, annotator):
    """Run a web annotator with the shared streamed client and cost controls."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(input_name, type=Path)
    parser.add_argument('guide', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--max-cost-usd', type=Decimal, required=True)
    parser.add_argument('--limit', type=int)
    parser.add_argument('--resume', action='store_true')
    args = parser.parse_args()
    logger = logging.getLogger(annotator.__module__)
    logger.setLevel(logging.INFO)
    logger.addHandler(logging.StreamHandler(sys.stdout))
    try:
        manifest = annotator(getattr(args, input_name), args.guide, args.destination, AnnotationClient(),
                             limit=args.limit, max_cost_usd=args.max_cost_usd, resume=args.resume, clock=utc_now)
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f'{parser.prog}: {error}\n')
    return args.destination, manifest


def main():
    destination, _ = run_cli(__doc__, 'sheet', annotate)
    model_sheet = quote(str(destination / 'sheet_model.csv'))
    print(f'.venv/bin/python -m experiments.kev_truth_audit_score <annotator-1 sheet> {model_sheet} '
          'results/kev_truth_audit/key.csv <new dir>')


if __name__ == '__main__':
    main()

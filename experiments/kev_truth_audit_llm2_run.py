"""Run the KEV product audit's second model annotator (LLM-2) on frozen evidence packets.

The API key is read from DEEPSEEK_API_KEY.
"""
import argparse
import csv
from datetime import datetime, timezone
from decimal import Decimal
import logging
import os
from pathlib import Path
import sys

from experiments.kev_truth_audit_llm2 import annotate
from experiments.kev_truth_audit_llm2_client import EvidenceAnnotationClient


def utc_now():
    return datetime.now(timezone.utc)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sheet', type=Path)
    parser.add_argument('guide', type=Path)
    parser.add_argument('packets', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--max-cost-usd', type=Decimal, required=True)
    parser.add_argument('--limit', type=int)
    parser.add_argument('--resume', action='store_true')
    args = parser.parse_args()
    api_key = os.environ.get('DEEPSEEK_API_KEY')
    if not api_key:
        parser.exit(1, f'{parser.prog}: DEEPSEEK_API_KEY is not set\n')
    for module in (annotate.__module__, EvidenceAnnotationClient.__module__):
        logger = logging.getLogger(module)
        logger.setLevel(logging.INFO)
        logger.addHandler(logging.StreamHandler(sys.stdout))
    try:
        manifest = annotate(args.sheet, args.guide, args.packets, args.destination, EvidenceAnnotationClient(api_key),
                            limit=args.limit, max_cost_usd=args.max_cost_usd, resume=args.resume, clock=utc_now)
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f'{parser.prog}: {error}\n')
    print(f'{manifest["status"]}: {len(manifest["cves"])} CVEs annotated, '
          f'{len(manifest["awaiting_evidence"])} awaiting evidence, ${manifest["estimated_cost_usd"]:.4f}')


if __name__ == '__main__':
    main()

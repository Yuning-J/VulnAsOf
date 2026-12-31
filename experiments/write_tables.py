"""Evaluate saved schedules, using labels only after decisions are complete."""
import argparse
from pathlib import Path

from vulnasof.evaluation.tables import write_outcome_tables
from vulnasof.signals.reader import SignalReader
from vulnasof.sources.validation import utc_day


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path, required=True)
    parser.add_argument('--release-sha256', required=True)
    parser.add_argument('--runs', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--holdout-start', type=utc_day, required=True)
    parser.add_argument('--development-end', type=utc_day, required=True)
    parser.add_argument('--draws', type=int, required=True)
    parser.add_argument('--seed', type=int, required=True)
    parser.add_argument('--followup-days', type=int, default=60)
    arguments = parser.parse_args()
    reader = SignalReader(arguments.release, arguments.release_sha256)
    write_outcome_tables(reader, arguments.runs, arguments.output, arguments.holdout_start, arguments.development_end, arguments.draws, arguments.seed, arguments.followup_days)


if __name__ == '__main__':
    main()

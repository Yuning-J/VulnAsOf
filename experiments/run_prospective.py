"""Run the first frozen cohort from local analysis-day inputs, without fetching."""
import argparse
import json
from pathlib import Path
import resource
import sys
import time

from vulnasof.prospective.analysis import run_analysis
from vulnasof.prospective.freeze import read_freeze
from vulnasof.signals.files import write_json
from vulnasof.sources.validation import utc_day


def main():
    started = time.perf_counter()
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('freeze-record', 'protocol', 'input-directory', 'feeds', 'history', 'epss', 'kev', 'provenance', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--analysis-day', type=utc_day, required=True)
    parser.add_argument('--historical-dry-run', action='store_true',
                        help='Permit a newer archive and fingerprinted uncommitted code; never a confirmatory run')
    arguments = parser.parse_args()
    inputs = {}
    for name in ('feeds', 'history', 'epss', 'kev', 'provenance'):
        inputs[name] = arguments.input_directory / getattr(arguments, name)
    repository = Path(__file__).resolve().parents[1]
    summary = run_analysis(read_freeze(arguments.freeze_record), repository, arguments.protocol, inputs,
                           arguments.output, arguments.analysis_day, arguments.historical_dry_run)
    divisor = 1024 * 1024 if sys.platform == 'darwin' else 1024
    write_json(arguments.output / 'measurements.json', {'seconds': time.perf_counter() - started,
               'peak_memory_mib': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / divisor,
               'arguments': sys.argv[1:]})
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()

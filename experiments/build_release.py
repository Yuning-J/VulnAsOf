"""Build a pinned signal release entirely from local raw files."""
import argparse
from pathlib import Path
import resource
import sys
import time

from vulnasof.signals.build import build_release
from vulnasof.signals.feed_build import build_feed_release
from vulnasof.signals.files import write_json
from vulnasof.sources.validation import utc_day


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('output', 'history', 'epss', 'kev', 'reports', 'patch-dates', 'provenance'):
        parser.add_argument('--' + name, type=Path, required=True)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--feeds', type=Path)
    inputs.add_argument('--snapshot', type=Path)
    parser.add_argument('--exclude-rejected', action='store_true')
    for name in ('start', 'end', 'history-start', 'evidence-end'):
        parser.add_argument('--' + name, type=utc_day, required=True)
    parser.add_argument('--missing-epss-day', type=utc_day, action='append', default=[])
    arguments = parser.parse_args()
    started = time.perf_counter()
    builder = build_feed_release if arguments.feeds else build_release
    builder_options = {'include_rejected': not arguments.exclude_rejected} if arguments.feeds else {}
    digest = builder(arguments.output, arguments.feeds or arguments.snapshot, arguments.history, arguments.epss,
                           arguments.kev, arguments.reports, arguments.patch_dates, arguments.provenance,
                           arguments.start, arguments.end, arguments.history_start, arguments.evidence_end,
                           arguments.missing_epss_day, **builder_options)
    divisor = 1024 * 1024 if sys.platform == 'darwin' else 1024
    write_json(arguments.output.parent / 'build_measurements.json', {'seconds': time.perf_counter() - started,
               'peak_memory_mib': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / divisor, 'release_sha256': digest})


if __name__ == '__main__':
    main()

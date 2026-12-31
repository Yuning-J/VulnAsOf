"""Build a status variant from a pinned snapshot produced by build_snapshot."""
import argparse
import json
from pathlib import Path
import resource
import sys
import time

from vulnasof.signals.feed_build import build_status_release
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.sources.validation import utc_day


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'output', 'history', 'epss', 'kev', 'reports', 'patch-dates', 'provenance'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--snapshot-sha256', required=True)
    for name in ('start', 'end', 'history-start', 'evidence-end'):
        parser.add_argument('--' + name, type=utc_day, required=True)
    parser.add_argument('--missing-epss-day', type=utc_day, action='append', default=[])
    parser.add_argument('--exclude-rejected', action='store_true')
    options = parser.parse_args()
    started = time.perf_counter()
    snapshot_path = options.source / 'records.jsonl'
    if sha256_file(snapshot_path) != options.snapshot_sha256:
        raise ValueError('Prepared snapshot differs from its explicit pin')
    metadata = json.loads((options.source / 'metadata.json').read_text())
    for source in metadata['feeds']:
        if sha256_file(Path(source['file'])) != source['sha256']:
            raise ValueError(f'Prepared snapshot feed differs from its pin: {source["file"]}')
    digest = build_status_release(options.output, snapshot_path, metadata, options.history, options.epss, options.kev,
                                  options.reports, options.patch_dates, options.provenance, options.start, options.end,
                                  options.history_start, options.evidence_end, options.missing_epss_day, not options.exclude_rejected)
    divisor = 1024 * 1024 if sys.platform == 'darwin' else 1024
    write_json(options.output.parent / 'build_measurements.json', {'seconds': time.perf_counter() - started,
               'peak_memory_mib': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / divisor, 'release_sha256': digest,
               'prepared_snapshot_sha256': options.snapshot_sha256})


if __name__ == '__main__':
    main()

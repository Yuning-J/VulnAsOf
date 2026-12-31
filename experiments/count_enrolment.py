"""Count completed addressable cohort KEV listings without running a policy."""
import argparse
import json
from pathlib import Path

from vulnasof.prospective.enrolment import count_enrolment, read_publications
from vulnasof.sources.kev import read_kev
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.sources.validation import utc_day


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--freeze-day', type=utc_day, required=True)
    parser.add_argument('--counting-day', type=utc_day, nargs='+', required=True)
    for name in ('feeds', 'kev', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    arguments = parser.parse_args()
    publications = read_publications(arguments.feeds)
    listings = read_kev(arguments.kev, max(arguments.counting_day))
    digest = sha256_file(arguments.kev)
    counts = []
    for day in arguments.counting_day:
        count = count_enrolment(publications, listings, arguments.freeze_day, day)
        count['kev_sha256'] = digest
        counts.append(count)
    count = counts[0] if len(counts) == 1 else counts
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    write_json(arguments.output, count)
    print(json.dumps(count, indent=2))


if __name__ == '__main__':
    main()

"""Write the publication-day descriptions of a signal release as inputs for the extraction run."""
import argparse
from datetime import date
import json
from pathlib import Path

import numpy as np

from vulnasof.signals.files import sha256_file, write_json
from vulnasof.signals.reader import SignalReader
from vulnasof.sources.validation import utc_day


def export_inputs(reader, output_directory, first_published_day, last_published_day, sample_size, seed):
    """Write one line per CVE published in the range whose publication-day description is known.

    A CVE whose description is unknown or empty on its publication day is counted and left out.
    With a positive `sample_size`, a seeded random sample of the eligible CVEs is written.
    """
    descriptions = reader.publication_descriptions()
    identifiers = reader.catalog['identifiers']
    publication_days = reader.catalog['published']
    eligible_columns = []
    unknown_count = 0
    empty_count = 0
    for column in np.flatnonzero((publication_days >= first_published_day) & (publication_days <= last_published_day)):
        description = descriptions[column]
        if description is None:
            unknown_count += 1
        elif not description.strip():
            empty_count += 1
        else:
            eligible_columns.append(int(column))
    written_columns = eligible_columns
    if sample_size:
        if sample_size > len(eligible_columns):
            raise ValueError('The sample is larger than the number of eligible CVEs')
        sampled = np.random.default_rng(seed).choice(len(eligible_columns), sample_size, replace=False)
        written_columns = []
        for position in sorted(sampled.tolist()):
            written_columns.append(eligible_columns[position])
    output_directory.mkdir(parents=True, exist_ok=True)
    inputs_path = output_directory / 'inputs.jsonl'
    with inputs_path.open('w') as inputs_file:
        for column in written_columns:
            description_record = {'cve_id': str(identifiers[column]), 'description': descriptions[column]}
            inputs_file.write(json.dumps(description_record, ensure_ascii=False) + '\n')
    write_json(output_directory / 'inputs_manifest.json', {
        'release_sha256': reader.digest,
        'first_published_day': str(date.fromordinal(first_published_day)),
        'last_published_day': str(date.fromordinal(last_published_day)),
        'eligible': len(eligible_columns), 'written': len(written_columns),
        'unknown_on_publication_day': unknown_count, 'empty_on_publication_day': empty_count,
        'sample_size': sample_size, 'seed': seed, 'inputs_sha256': sha256_file(inputs_path)})
    return len(written_columns)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path, required=True)
    parser.add_argument('--release-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--published-from', type=utc_day, required=True)
    parser.add_argument('--published-through', type=utc_day, required=True)
    parser.add_argument('--sample-size', type=int, default=0)
    parser.add_argument('--seed', type=int, default=0)
    arguments = parser.parse_args()
    reader = SignalReader(arguments.release, arguments.release_sha256)
    written = export_inputs(reader, arguments.output, arguments.published_from, arguments.published_through,
                            arguments.sample_size, arguments.seed)
    print(f'Wrote {written} descriptions')


if __name__ == '__main__':
    main()

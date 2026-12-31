"""Build and optionally compare a minimal snapshot using only local NVD feeds."""
import argparse
import json
from pathlib import Path

from vulnasof.signals.files import write_json
from vulnasof.sources.nvd_feeds import build_snapshot
from vulnasof.sources.validation import utc_day


def parity_fields(record):
    vectors = []
    for metric in record['cvss']:
        vectors.append((metric['scorer'], metric['version'], metric['vector_string'], metric['base_score']))
    descriptions = []
    for description in record['descriptions']:
        if description['lang'] == 'en':
            descriptions.append(description['value'])
    assessments = []
    for assessment in record['ssvc']:
        assessments.append(json.dumps(assessment, sort_keys=True))
    return {'published': utc_day(record['published']), 'cvss': sorted(vectors), 'description': descriptions,
            'cwes': sorted(record['cwe_ids']), 'ssvc': sorted(assessments)}


def compare_snapshot(snapshot_path, reference_path, output):
    """Compare every reference CVE and preserve both sides of every difference."""
    snapshot_file = snapshot_path.open()
    pending = json.loads(next(snapshot_file))
    compared = 0
    differences = []
    with reference_path.open() as reference_file, (output / 'parity_differences.jsonl').open('w') as differences_file:
        for line in reference_file:
            reference = json.loads(line)
            identifier = reference['cve_id']
            while pending is not None and pending['cve_id'] < identifier:
                following = next(snapshot_file, None)
                pending = json.loads(following) if following else None
            if pending is None or pending['cve_id'] != identifier:
                differences_file.write(json.dumps({'cve_id': identifier, 'missing': True}) + '\n')
                differences.append(identifier)
                continue
            expected = parity_fields(reference)
            observed = parity_fields(pending)
            compared += 1
            for field in expected:
                if expected[field] != observed[field]:
                    differences_file.write(json.dumps({'cve_id': identifier, 'field': field, 'reference': expected[field], 'new': observed[field]}) + '\n')
                    differences.append(identifier)
    snapshot_file.close()
    summary = {'reference_cves': compared, 'differences': len(differences), 'different_cves': len(set(differences))}
    write_json(output / 'parity.json', summary)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--feeds', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--reference', type=Path)
    options = parser.parse_args()
    options.output.mkdir(parents=True, exist_ok=False)
    snapshot_path = options.output / 'records.jsonl'
    database_path = options.output / 'snapshot.sqlite'
    metadata = build_snapshot(options.feeds, snapshot_path, database_path)
    write_json(options.output / 'metadata.json', metadata)
    database_path.unlink()
    if options.reference:
        print(json.dumps(compare_snapshot(snapshot_path, options.reference, options.output)), flush=True)


if __name__ == '__main__':
    main()

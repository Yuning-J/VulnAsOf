"""Validate stage-2 table partitions, precision bounds and input preservation."""
import csv
import json
from pathlib import Path

from vulnasof.signals.files import sha256_file, write_json


def check_integrity(directory, release):
    provenance = json.loads((directory / 'input_provenance.json').read_text())
    preserved = 0
    for name, digest in provenance['verified_files'].items():
        if sha256_file(release / name) != digest:
            raise ValueError('Input changed: ' + name)
        preserved += 1
    if sha256_file(release / 'manifest.json') != provenance['manifest_sha256']:
        raise ValueError('Input manifest changed')
    cells = 0
    for filename in ('coverage.csv', 'kev_moments.csv'):
        with (directory / filename).open() as handle:
            for row in csv.DictReader(handle):
                eligible, matched, unknown, no_match = int(row['eligible']), int(row['matched']), int(row['unknown']), int(row['known_no_match'])
                if eligible != matched + unknown + no_match:
                    raise ValueError('Invalid partition')
                predicted, correct = int(row['predicted_products']), int(row['true_positive_products'])
                if not 0 <= correct <= predicted or correct < matched:
                    raise ValueError('Invalid set precision counts')
                if row['micro_precision'] and not 0 <= float(row['micro_precision']) <= 1:
                    raise ValueError('Precision outside bounds')
                cells += 1
    with (directory / 'threshold.json').open() as handle:
        threshold = json.load(handle)
    with (directory / 'development_predictions.csv').open() as handle:
        for row in csv.DictReader(handle):
            if row['published'] >= '2023-01-01':
                raise ValueError('Held-out CVE in development sample')
    totals = json.loads((directory / 'exclusions.json').read_text())
    catalogue, included, excluded = 0, 0, 0
    for counts in totals.values():
        no_truth = counts.get('no_final_vulnerable_cpe', 0) + counts.get('unknown_final_configuration', 0)
        if counts['catalogue'] != counts.get('included', 0) + no_truth:
            raise ValueError('Exclusion partition invalid')
        catalogue += counts['catalogue']
        included += counts.get('included', 0)
        excluded += no_truth
    sample = json.loads((directory / 'mismatch_sample.json').read_text())['sample']
    if len(sample) != 100:
        raise ValueError('Error sample is not 100')
    inventory_rows = 0
    with (directory / 'inventory_kev.csv').open() as handle:
        for row in csv.DictReader(handle):
            eligible = int(row['eligible_listing'])
            if eligible + int(row['outside_followup']) != int(row['affected_kev']):
                raise ValueError('Invalid inventory follow-up partition')
            if not 0 <= int(row['alerted_listing']) <= eligible or not 0 <= int(row['alerted_snapshot']) <= eligible:
                raise ValueError('Invalid inventory alert counts')
            if int(row['unknown_listing']) > eligible - int(row['alerted_listing']):
                raise ValueError('Invalid inventory unknown count')
            inventory_rows += 1
    annotations = json.loads((directory / 'error_annotations.json').read_text())
    causes = ('alias', 'product family versus product', 'version in product name', 'vendor renamed', 'other')
    for mismatch in sample:
        annotation = annotations[mismatch['cve']]
        if annotation['cause'] not in causes or not annotation['note']:
            raise ValueError('Unclassified error sample')
    summary = {'agreement': True, 'preserved_release_files': preserved, 'coverage_and_moment_rows_checked': cells,
        'catalogue': catalogue, 'included': included, 'excluded_without_truth': excluded,
        'threshold': threshold['threshold'], 'development_cves': threshold['sample_size'],
        'heldout_leakage': 0, 'error_sample': len(sample), 'inventory_rows_checked': inventory_rows}
    write_json(directory / 'integrity_check.json', summary)
    return summary


if __name__ == '__main__':
    print(check_integrity(Path('results/stage2'), Path('results/stage1b/release')))

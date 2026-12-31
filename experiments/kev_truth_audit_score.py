"""Score two completed blind sheets and optionally apply explicit adjudications."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import sys

from experiments.kev_truth_audit_units import ANNOTATOR_FIELDS, KEY_FIELDS, TRIPLE_FIELDS, UNIT_FIELDS
from experiments.matching_inputs import load_final_truth
from vulnasof.signals.files import write_csv

VERDICTS = ('yes', 'no', 'unclear')
FINAL_TRUTH = Path('results/stage2/final_truth.jsonl')


def read_rows(path, required_fields):
    """Read a CSV keyed by unit ID, rejecting duplicate keys and malformed rows."""
    rows = {}
    # Some version lists are larger than the CSV parser's default field limit.
    previous_limit = csv.field_size_limit(sys.maxsize)
    try:
        with path.open(newline='', encoding='utf-8-sig') as handle:
            reader = csv.DictReader(handle, strict=True)
            fields = reader.fieldnames or []
            if len(fields) != len(set(fields)) or not set(required_fields).issubset(fields):
                raise ValueError(f'{path}: missing required columns or repeated header')
            for row in reader:
                unit_id = row['unit_id']
                if None in row or None in row.values() or not unit_id or unit_id in rows:
                    raise ValueError(f'{path}:{reader.line_num}: malformed row or duplicate unit_id')
                rows[unit_id] = row
    finally:
        csv.field_size_limit(previous_limit)
    return rows


def read_verdicts(path, key, *, adjudication=False):
    """Read valid labels and confirm that sheet identities match the key."""
    fields = ('unit_id', 'affected') if adjudication else (*UNIT_FIELDS, *ANNOTATOR_FIELDS)
    rows = read_rows(path, fields)
    if rows.keys() - key.keys() or (not adjudication and rows.keys() != key.keys()):
        raise ValueError(f'{path}: unit_id set differs from the key')
    for unit_id, row in rows.items():
        if row['affected'] not in VERDICTS:
            raise ValueError(f'{path}: blank or invalid affected verdict for {unit_id}')
        if not adjudication and any(row[field] != key[unit_id][field] for field in UNIT_FIELDS[1:]):
            raise ValueError(f'{path}: CVE or product differs from key for {unit_id}')
    return rows


def agreement(verdict_pairs):
    """Return raw agreement and Cohen's kappa for three nominal verdict labels."""
    total = len(verdict_pairs)
    if not total:
        return None, None
    first = Counter()
    second = Counter()
    matches = 0
    for left, right in verdict_pairs:
        first[left] += 1
        second[right] += 1
        matches += left == right
    expected = sum(first[label] * second[label] for label in VERDICTS)
    denominator = total * total - expected
    kappa = (matches * total - expected) / denominator if denominator else None
    return matches / total, kappa


def score_agreement(key, first, second):
    """Return agreement rows and adjudication evidence for all disagreements."""
    verdict_pairs = {'overall': [], 'in_nvd_truth': [], 'outside_nvd_truth': []}
    disagreements = []
    for unit_id, unit in key.items():
        left, right = first[unit_id], second[unit_id]
        pair = (left['affected'], right['affected'])
        verdict_pairs['overall'].append(pair)
        group = 'in_nvd_truth' if unit['in_nvd_truth'] == '1' else 'outside_nvd_truth'
        verdict_pairs[group].append(pair)
        if pair[0] != pair[1]:
            evidence = tuple(map(unit.__getitem__, UNIT_FIELDS))
            evidence += tuple(map(left.__getitem__, ANNOTATOR_FIELDS))
            evidence += tuple(map(right.__getitem__, ANNOTATOR_FIELDS))
            disagreements.append(evidence)
    metrics = []
    for group, pairs in verdict_pairs.items():
        metrics.append((group, len(pairs), *agreement(pairs)))
    return metrics, disagreements


def correct_truth(truth, key, adjudications):
    """Apply explicit yes/no decisions to the complete baseline truth."""
    revised = dict(truth)
    changes = {1: Counter(), 2: Counter(), 3: Counter()}
    for unit_id, unit in key.items():
        cve = unit['cve']
        triple = tuple(map(unit.__getitem__, TRIPLE_FIELDS))
        in_truth = unit['in_nvd_truth'] == '1'
        if cve not in truth or (triple in truth[cve]) != in_truth:
            raise ValueError(f'Key and baseline truth differ for {unit_id}')
        if unit_id not in adjudications:
            continue
        verdict = adjudications[unit_id]['affected']
        tier = int(unit['tier'])
        if verdict == 'no' and in_truth:
            revised[cve] = revised[cve] - {triple}
            changes[tier]['removed'] += 1
        if verdict == 'yes' and not in_truth and '1' in (unit['admitted_either'], unit['admitted_terminal']):
            revised[cve] = revised[cve] | {triple}
            changes[tier]['added'] += 1
    return revised, changes


def validate_key(key, path):
    """Check the key's binary flags, tier, ownership and unique product identities."""
    identities = set()
    for unit_id, unit in key.items():
        identity = tuple(map(unit.__getitem__, UNIT_FIELDS[1:]))
        flags = (unit['in_nvd_truth'], unit['admitted_either'], unit['admitted_terminal'])
        if (not all(identity) or identity in identities or any(flag not in ('0', '1') for flag in flags)
                or '1' not in flags or unit['tier'] not in ('1', '2', '3')
                or not unit['inventory_count'].isascii() or not unit['inventory_count'].isdecimal()
                or int(unit['inventory_count']) < 1):
            raise ValueError(f'{path}: invalid unit in key for {unit_id}')
        identities.add(identity)


def score_sheets(first_path, second_path, key_path, destination, *, adjudication_path=None, truth_path=FINAL_TRUTH):
    """Validate inputs and write the selected scoring artifacts to a fresh directory."""
    key = read_rows(key_path, KEY_FIELDS)
    validate_key(key, key_path)
    first = read_verdicts(first_path, key)
    second = read_verdicts(second_path, key)
    metrics, disagreements = score_agreement(key, first, second)
    if adjudication_path is not None:
        adjudications = read_verdicts(adjudication_path, key, adjudication=True)
        revised, changes = correct_truth(load_final_truth(truth_path), key, adjudications)

    destination.mkdir()
    write_csv(destination / 'agreement.csv', ('group', 'unit_count', 'raw_agreement', 'cohens_kappa'), metrics)
    disagreement_fields = list(UNIT_FIELDS)
    for annotator in (1, 2):
        for field in ANNOTATOR_FIELDS:
            disagreement_fields.append(f'annotator_{annotator}_{field}')
    write_csv(destination / 'disagreements.csv', disagreement_fields, disagreements)
    if adjudication_path is not None:
        with (destination / 'corrected_truth.jsonl').open('w', encoding='utf-8') as handle:
            for cve, triples in sorted(revised.items()):
                handle.write(json.dumps([cve, sorted(triples)]) + '\n')
        counts = []
        for tier, changes_by_type in changes.items():
            counts.append((tier, changes_by_type['added'], changes_by_type['removed']))
        write_csv(destination / 'truth_changes_by_tier.csv', ('tier', 'added', 'removed'), counts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sheet_1', type=Path)
    parser.add_argument('sheet_2', type=Path)
    parser.add_argument('key', type=Path)
    parser.add_argument('destination', type=Path, help='New directory for scoring artifacts')
    parser.add_argument('--adjudication', type=Path, help='CSV of explicit unit_id, affected verdicts')
    parser.add_argument('--truth', type=Path, default=FINAL_TRUTH,
                        help='Full final NVD truth JSONL used for corrections')
    args = parser.parse_args()
    try:
        score_sheets(args.sheet_1, args.sheet_2, args.key, args.destination,
                     adjudication_path=args.adjudication, truth_path=args.truth)
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f'{parser.prog}: {error}\n')


if __name__ == '__main__':
    main()

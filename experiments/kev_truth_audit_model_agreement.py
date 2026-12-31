"""Agreement between the two model annotators on the units both have judged.

Reads only the two model sheets, never the key or a human annotator's sheet, so it
can run before the blind comparison. Units left blank by either sheet are counted
as pending and left out of the agreement.
"""
import argparse
from collections import Counter
from pathlib import Path

from experiments.kev_truth_audit_score import VERDICTS, agreement, read_rows
from experiments.kev_truth_audit_units import ANNOTATOR_FIELDS, UNIT_FIELDS
from vulnasof.signals.files import sha256_file, write_csv, write_json


def compare(first, second):
    """Return verdict pairs by unit ID, disagreement rows and the number of pending units."""
    if first.keys() != second.keys():
        raise ValueError('The two sheets list different units')
    pairs = {}
    disagreements = []
    pending = 0
    for unit_id, left in first.items():
        right = second[unit_id]
        if not left['affected'] or not right['affected']:
            pending += 1
            continue
        pairs[unit_id] = (left['affected'], right['affected'])
        if left['affected'] != right['affected']:
            row = []
            for field in UNIT_FIELDS:
                row.append(left[field])
            for field in ANNOTATOR_FIELDS:
                row.append(left[field])
            for field in ANNOTATOR_FIELDS:
                row.append(right[field])
            disagreements.append(row)
    return pairs, disagreements, pending


def confusion(pairs):
    counts = Counter(pairs.values())
    table = {}
    for left in VERDICTS:
        table[left] = {}
        for right in VERDICTS:
            table[left][right] = counts[(left, right)]
    return table


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('llm1_sheet', type=Path)
    parser.add_argument('llm2_sheet', type=Path)
    parser.add_argument('destination', type=Path)
    arguments = parser.parse_args()
    arguments.destination.mkdir(parents=True, exist_ok=False)
    fields = (*UNIT_FIELDS, *ANNOTATOR_FIELDS)
    pairs, disagreements, pending = compare(read_rows(arguments.llm1_sheet, fields),
                                            read_rows(arguments.llm2_sheet, fields))
    raw, kappa = agreement(list(pairs.values()))
    headers = list(UNIT_FIELDS)
    for annotator in ('llm1', 'llm2'):
        for field in ANNOTATOR_FIELDS:
            headers.append(f'{annotator}_{field}')
    write_csv(arguments.destination / 'disagreements.csv', headers, disagreements)
    write_json(arguments.destination / 'summary.json', {
        'llm1_sheet_sha256': sha256_file(arguments.llm1_sheet), 'llm2_sheet_sha256': sha256_file(arguments.llm2_sheet),
        'units_compared': len(pairs), 'units_pending': pending, 'raw_agreement': raw, 'cohen_kappa': kappa,
        'disagreements': len(disagreements), 'confusion_llm1_rows_llm2_columns': confusion(pairs)})


if __name__ == '__main__':
    main()

"""Combine two completed sheets and the adjudicator's decisions into one verdict per unit.

Units where both sheets agree keep the shared verdict; every disagreement must have
exactly one decision, and a decision for an agreed unit is refused. The output is
the --adjudication input of kev_truth_audit_score.
"""
import argparse
from pathlib import Path

from experiments.kev_truth_audit_score import VERDICTS, read_rows
from experiments.kev_truth_audit_units import ANNOTATOR_FIELDS, UNIT_FIELDS
from vulnasof.signals.files import write_csv

DECISION_FIELDS = ('unit_id', 'affected', 'basis')


def combine(first, second, decisions):
    """Return (unit_id, affected, source) rows in the first sheet's order."""
    if first.keys() != second.keys():
        raise ValueError('The two sheets list different units')
    unknown = decisions.keys() - first.keys()
    if unknown:
        raise ValueError(f'Decisions for units not in the sheets: {sorted(unknown)}')
    verdicts = []
    for unit_id, left in first.items():
        agreed = left['affected'] == second[unit_id]['affected']
        if agreed and unit_id in decisions:
            raise ValueError(f'Decision given for agreed unit {unit_id}')
        if not agreed and unit_id not in decisions:
            raise ValueError(f'No decision for disagreement {unit_id}')
        if agreed:
            verdicts.append((unit_id, left['affected'], 'agreement'))
            continue
        decision = decisions[unit_id]['affected']
        if decision not in VERDICTS:
            raise ValueError(f'Invalid decision for {unit_id}: {decision!r}')
        verdicts.append((unit_id, decision, 'adjudication'))
    return verdicts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sheet_1', type=Path)
    parser.add_argument('sheet_2', type=Path)
    parser.add_argument('decisions', type=Path, help='CSV of unit_id, affected, basis for each disagreement')
    parser.add_argument('destination', type=Path, help='New CSV of unit_id, affected, source')
    arguments = parser.parse_args()
    if arguments.destination.exists():
        parser.exit(1, f'{parser.prog}: {arguments.destination} exists\n')
    fields = (*UNIT_FIELDS, *ANNOTATOR_FIELDS)
    verdicts = combine(read_rows(arguments.sheet_1, fields), read_rows(arguments.sheet_2, fields),
                       read_rows(arguments.decisions, DECISION_FIELDS))
    write_csv(arguments.destination, ('unit_id', 'affected', 'source'), verdicts)


if __name__ == '__main__':
    main()

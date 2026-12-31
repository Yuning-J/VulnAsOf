"""Count every queue admission of the dated rules and of their union with the model (exploratory).

The counts cover the 200 sampled inventories and all cohort CVEs, exploited or not, so they show how
many admissions the 342 added timely admissions of later-listed CVEs arrive with.
"""
import argparse
import json
from pathlib import Path

from experiments import decision_chain_llm as chain
from experiments.decision_chain_inputs import cohort_columns
from experiments.revision_admission_flow import POOLED, model_admissions
from experiments.revision_batch3_inputs import fingerprints, replay_inputs
from vulnasof.signals.files import write_json


def count_admissions(rule_entries, model_entries, cohort):
    """Return cohort admissions under the rules, under the union, and those only the model makes."""
    rules_total = 0
    union_total = 0
    for inventory, rule_days in rule_entries.items():
        union_days = chain.union_entries(rule_days, model_entries[inventory])
        rules_total += sum(int(column) in cohort for column in rule_days)
        union_total += sum(int(column) in cohort for column in union_days)
    return {'rules': rules_total, 'union': union_total, 'model_only': union_total - rules_total}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, default=Path('results/revision_admission_totals_v1'))
    arguments = parser.parse_args()
    arguments.destination.mkdir(parents=True, exist_ok=False)
    reader, inventories, _truth, _verifiable, rule_entries = replay_inputs()
    pooled = json.loads(POOLED.read_text())
    model_entries = model_admissions(reader, inventories, pooled, fingerprints(POOLED))
    totals = count_admissions(rule_entries, model_entries, set(cohort_columns(reader).values()))
    write_json(arguments.destination / 'admission_totals.json', totals)
    print(totals)


if __name__ == '__main__':
    main()

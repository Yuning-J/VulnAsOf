"""Generate both blinded KEV product-truth annotation sheets and their key."""
from collections import Counter
import json
from pathlib import Path
from random import Random
from uuid import uuid4

from experiments.kev_truth_audit_inputs import load_sheet_context, load_units
from experiments.kev_truth_audit_units import KEY_FIELDS, SHEET_FIELDS, select_units
from experiments.matching_truth import SOURCE_ROOT
from experiments.matching_truth_annotation import affected_entries, collect_record_text
from vulnasof.signals.files import write_csv


def record_context(containers):
    """Project the CVE record to description, reference URLs and affected context."""
    description, urls = collect_record_text(containers)
    entries = []
    for source_entry in affected_entries(containers):
        entry = source_entry['affected']
        entries.append({
            'source': source_entry['source'],
            'vendor': entry.get('vendor', ''),
            'product': entry.get('product', ''),
            'versions': entry.get('versions', []),
        })
    return description, json.dumps(urls, ensure_ascii=False), json.dumps(entries, ensure_ascii=False)


def write_sheets(destination, units, records, titles, make_id):
    """Write the key and two permutations of the same allowlisted sheet rows."""
    contexts = {}
    for cve, containers in records.items():
        contexts[cve] = record_context(containers)
    sheet_rows = []
    key_rows = []
    unit_ids = set()
    for unit in units:
        unit_id = str(make_id())
        if not unit_id or unit_id in unit_ids:
            raise ValueError('Audit unit identifiers must be nonempty and unique')
        unit_ids.add(unit_id)
        identity = (unit_id, unit.cve, *unit.triple)
        sheet_rows.append((*identity, titles.get(unit.triple, ''), *contexts[unit.cve], '', '', '', ''))
        key_rows.append((*identity, int(unit.in_nvd_truth), int(unit.admitted_either),
                         int(unit.admitted_terminal), unit.inventory_count, unit.tier))
    if len(sheet_rows) < 2:
        raise ValueError('Two different row orders require at least two units')
    first = list(sheet_rows)
    second = list(sheet_rows)
    Random(1).shuffle(first)
    second_order = Random(2)
    second_order.shuffle(second)
    while first == second:
        second_order.shuffle(second)
    write_csv(destination / 'key.csv', KEY_FIELDS, key_rows)
    write_csv(destination / 'sheet_annotator_1.csv', SHEET_FIELDS, first)
    write_csv(destination / 'sheet_annotator_2.csv', SHEET_FIELDS, second)


def count_units(units):
    """Summarize distinct identities and cross-tabulate tiers by source."""
    cves = set()
    triples = set()
    by_tier = {}
    for tier in (1, 2, 3):
        by_tier[tier] = Counter(truth_only=0, admission_only=0, both=0)
    for unit in units:
        cves.add(unit.cve)
        triples.add(unit.triple)
        admitted = unit.admitted_either or unit.admitted_terminal
        if unit.in_nvd_truth:
            source = 'both' if admitted else 'truth_only'
        else:
            source = 'admission_only'
        by_tier[unit.tier][source] += 1
    return {'units': len(units), 'cves': len(cves), 'triples': len(triples), 'by_tier': by_tier}


def main():
    """Generate the fixed audit files using only previously saved inputs."""
    results = Path('results')
    destination = results / 'kev_truth_audit'
    for filename in ('key.csv', 'sheet_annotator_1.csv', 'sheet_annotator_2.csv'):
        if (destination / filename).exists():
            raise FileExistsError(destination / filename)
    units, provenance, pair_counts = load_units(results)
    selected = select_units(units)
    records, titles, context_digests = load_sheet_context(results / 'stage2', SOURCE_ROOT, selected, provenance)
    destination.mkdir(exist_ok=True)
    write_sheets(destination, selected, records, titles, uuid4)
    print(json.dumps({
        'full': count_units(units),
        'selected': count_units(selected),
        'addressable_inventory_cve_pairs': pair_counts,
        'missing_dictionary_titles': sum(unit.triple not in titles for unit in selected),
        'missing_descriptions': sum(not collect_record_text(containers)[0] for containers in records.values()),
        'missing_reference_urls': sum(not collect_record_text(containers)[1] for containers in records.values()),
        'inputs': {**provenance, **context_digests},
    }, indent=2))


if __name__ == '__main__':
    main()

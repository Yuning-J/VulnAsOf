"""Replay the primary decision chain under the adjudicated KEV product reference."""
import argparse
import csv
from pathlib import Path
import re

from experiments.decision_chain_inputs import LAST, RELEASE_PIN, cohort_columns, inventory_index
from experiments.decision_chain_matching import first_inventory_alerts
from experiments.kev_truth_audit_score import correct_truth, read_rows, read_verdicts, validate_key
from experiments.kev_truth_audit_units import KEY_FIELDS, TRIPLE_FIELDS, UNIT_FIELDS
from experiments.matching_inputs import load_final_truth
from experiments.matching_truth_replay import (
    DECISION_CHAIN, RELEASE, STAGE2, build_factorial_runs, load_replay_inputs, project_reference, replay_primary,
    save_variant, verify_baseline,
)
from vulnasof.signals.files import sha256_file, write_csv, write_json

SUPPORTED_FACTORIALS = ('primary', 'CVSS-any')


def read_adjudication(key_path, adjudication_path):
    key = read_rows(key_path, KEY_FIELDS)
    validate_key(key, key_path)
    return key, read_verdicts(adjudication_path, key, adjudication=True)


def build_variants(truth, key, adjudications, clusters=()):
    """Use the audited membership changes to select adjudications for each counterfactual."""
    clusters = dict.fromkeys(clusters)
    for cve in clusters:
        if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}', cve):
            raise ValueError(f'Invalid cluster CVE: {cve}')

    audited, counts = correct_truth(truth, key, adjudications)
    edits = []
    directional = {'removed': {}, 'added': {}}
    for unit_id, unit in key.items():
        cve = unit['cve']
        triple = tuple(map(unit.__getitem__, TRIPLE_FIELDS))
        now_affected = triple in audited[cve]
        if now_affected == (triple in truth[cve]):
            continue
        direction = 'added' if now_affected else 'removed'
        edits.append((unit_id, cve, *triple, unit['tier'], direction))
        directional[direction][unit_id] = adjudications[unit_id]

    variants = {'baseline': truth, 'audited': audited}
    for name, direction in (('removals_only', 'removed'), ('additions_only', 'added')):
        variants[name], _ = correct_truth(truth, key, directional[direction])
    for cve in clusters:
        variants[f'audited_without_{cve}'] = reference_excluding(truth, key, adjudications, {cve})
    if clusters:
        variants['audited_without_clusters'] = reference_excluding(truth, key, adjudications, clusters)
    return variants, edits, counts


def reference_excluding(truth, key, adjudications, excluded):
    selected = {}
    for unit_id, verdict in adjudications.items():
        if key[unit_id]['cve'] not in excluded:
            selected[unit_id] = verdict
    revised, _ = correct_truth(truth, key, selected)
    return revised


def summarize_effects(effects, baseline=None):
    """Report all-year sampled-inventory effects and differences in percentage points."""
    medians, changes = {}, {}
    for row in effects:
        if row['publication_year'] != 'all':
            continue
        effect = row['effect']
        median = row['median']
        medians[effect] = 100 * median if median is not None else None
        if effect == 'total':
            total = row
        previous = medians[effect] if baseline is None else baseline[effect]
        changes[effect] = medians[effect] - previous if medians[effect] is not None and previous is not None else None
    return {'eligible_inventories': total['inventories_with_metric'], 'positive_total_effects': total['positive'],
            'zero_total_effects': total['zero'], 'negative_total_effects': total['negative'],
            'median_effects_pp': medians, 'change_from_baseline_pp': changes}


def format_effect(value):
    return f'{value:+.1f}' if value is not None else '—'


def write_report(destination, summary):
    lines = [
        '# KEV product truth audit replay', '',
        'Effects are medians of the paired all-year contrasts across sampled inventories with an addressable KEV. '
        'Effects and changes from baseline (Δ) are in percentage points.', '',
        '| Reference | Eligible | Positive total | Zero total | Total overstatement (Δ) | Matching (Δ) | Ranking (Δ) | Interaction (Δ) |',
        '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
    ]
    for name, result in summary['variants'].items():
        cells = [f'`{name}`', str(result['eligible_inventories']), str(result['positive_total_effects']),
                 str(result['zero_total_effects'])]
        for effect, median in result['median_effects_pp'].items():
            cells.append(f"{format_effect(median)} ({format_effect(result['change_from_baseline_pp'][effect])})")
        lines.append('| ' + ' | '.join(cells) + ' |')

    lines.extend(('', '| Audit tier | Added | Removed |', '| --- | ---: | ---: |'))
    for tier, counts in summary['edit_counts_by_tier'].items():
        lines.append(f"| {tier} | {counts['added']} | {counts['removed']} |")
    lines.extend(('', '| Input | SHA-256 |', '| --- | --- |'))
    for name, digest in summary['inputs_sha256'].items():
        lines.append(f'| {name.replace("_", " ")} | `{digest}` |')
    (destination / 'REPORT.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')


def replay_audit(adjudication_path, key_path, destination, clusters=(), *, factorial='primary',
                 release=RELEASE, stage2=STAGE2, decision_chain=DECISION_CHAIN,
                 release_pin=RELEASE_PIN, last=LAST):
    """Validate the inputs and save the baseline and corrected factorial replays."""
    if factorial not in SUPPORTED_FACTORIALS:
        raise ValueError(f'Unsupported factorial: {factorial}')
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f'Destination already exists: {destination}')
    key, adjudications = read_adjudication(key_path, adjudication_path)
    reader, inventories, records, dictionary, digests = load_replay_inputs(release, stage2, decision_chain, release_pin)
    truth = load_final_truth(stage2 / 'final_truth.jsonl')
    variants, edits, counts = build_variants(truth, key, adjudications, clusters)
    inventory_path = decision_chain / 'inventories.json'
    inputs = {'release_manifest': reader.digest, 'final_truth': digests['final_truth.jsonl'],
              'key': sha256_file(key_path), 'adjudication': sha256_file(adjudication_path),
              'inventories': sha256_file(inventory_path)}
    destination.mkdir()

    cohort = cohort_columns(reader)
    owners = inventory_index(inventories)
    alerts = first_inventory_alerts(records, cohort, dictionary, None, owners, last)
    runs_by_variant, all_runs = {}, []
    for name, reference in variants.items():
        intersections, verifiable = project_reference(cohort, reference, owners, inventories)
        runs = build_factorial_runs(inventories, intersections, verifiable, alerts, reader, factorial, last=last)
        runs_by_variant[name] = runs
        all_runs.extend(runs)
    replay_primary(reader, all_runs, last=last)

    checks, results = {}, {}
    for name, runs in runs_by_variant.items():
        variant_path = destination / name
        variant_path.mkdir()
        effects = save_variant(variant_path, reader, runs, last=last, factorial=factorial)
        if name == 'baseline':
            checks = verify_baseline(variant_path, decision_chain, factorial=factorial)
        baseline = results.get('baseline')
        results[name] = summarize_effects(effects, baseline['median_effects_pp'] if baseline is not None else None)

    edit_counts = {}
    for tier, directions in counts.items():
        edit_counts[tier] = {'added': directions['added'], 'removed': directions['removed']}
    summary = {'factorial': factorial, 'variants': results, 'inputs_sha256': inputs,
               'edit_counts_by_tier': edit_counts, 'baseline_csv_rows_exact': checks}
    write_csv(destination / 'edits.csv', (*UNIT_FIELDS, 'tier', 'direction'), edits)
    write_json(destination / 'summary.json', summary)
    write_report(destination, summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('adjudication', type=Path)
    parser.add_argument('key', type=Path)
    parser.add_argument('destination', type=Path, help='New directory for replay artifacts')
    parser.add_argument('--cluster', action='append', default=[], metavar='CVE')
    parser.add_argument('--factorial', choices=SUPPORTED_FACTORIALS, default='primary',
                        help='Decision-chain 2x2 factorial to replay (default: primary Two-tier)')
    args = parser.parse_args()
    try:
        replay_audit(args.adjudication, args.key, args.destination, args.cluster, factorial=args.factorial)
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f'{parser.prog}: {error}\n')


if __name__ == '__main__':
    main()

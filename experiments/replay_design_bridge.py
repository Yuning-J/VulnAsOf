"""Compare archived inventory and catalogue schedules with a dated pooled queue."""
from collections import Counter, defaultdict
from datetime import date
import json
from pathlib import Path
from time import perf_counter

import numpy as np

from experiments.cvss_two_tier_gate import (
    AGE_DAYS, ARCHIVE, DRAW_COUNT, POLICIES, SEED as CATALOGUE_SEED, SEVERITY,
    inventory_aligned_outcomes, saved_schedules,
)
from experiments.decision_chain_executable_inference import PRIMARY, summarize_intervals
from experiments.decision_chain_inputs import (
    FIRST, INVENTORY_COUNT, LAST, RELEASE_PIN, SEED as INVENTORY_SEED,
    cohort_columns, inventory_index, load_matching_inputs, verify_file,
)
from experiments.decision_chain_matching import first_inventory_alerts
from experiments.decision_chain_outcomes import YEARS
from experiments.decision_chain_replay import Arm, build_run, replay
from experiments.decision_chain_robustness_inference import week_counts
from experiments.decision_chain_robustness_measurements import (
    check_outcome_rows, read_indicators, reconstruct_coverage,
)
from vulnasof.engine.capacity import inflow_capacity
from vulnasof.evaluation.bootstrap import paired_interval
from vulnasof.signals.files import sha256_file, write_csv, write_json
from vulnasof.signals.reader import SignalReader

RESULTS = Path('results')
DESTINATION = RESULTS / 'replay_design_bridge_v1'
INVENTORY_ARCHIVE = RESULTS / 'decision_chain_executable_rankings'
INVENTORY_ARMS = ('either/CVSS-any/dated', 'either/Two-tier/dated')
CAPACITY = 0.15
BRIDGE_SEED = 20261213
ARMS = ('A0', 'A2', 'A1', 'P1', 'W1', 'W0')
LABELS = ('Per-inventory baseline', 'Pooled pairs', 'One vote per CVE',
          'Pooled queue', 'Catalogue, inventory endpoint', 'Whole-catalogue baseline')
WEEK_BOOTSTRAP = 'Publication-week'
INVENTORY_BOOTSTRAP = 'Two-stage inventory and publication-week'
PAIR_FIELDS = ('inventory', 'cve', 'publication_date', 'cvss_any_preempted', 'two_tier_preempted')
CVE_FIELDS = PAIR_FIELDS[1:] + ('kev_listing_date', 'cvss_any_remediation_date', 'two_tier_remediation_date')

DESIGN = """# Replay design bridge

## Design differences

1. **Endpoint aggregation and weighting.** The inventory replay first computes
   coverage within each inventory and takes the median of paired coverage
   differences. Each eligible inventory has equal influence on that median.
   A CVE can appear in many inventories. Pooling pairs gives each appearance
   equal weight, and inverse-multiplicity weighting gives each distinct CVE
   one vote. The catalogue counts each CVE once.
2. **Endpoint population.** The catalogue baseline covers 377 addressable KEV
   CVEs. The inventory endpoint requires an intersection with terminal NVD
   product truth for at least one sampled inventory. Addressability uses
   listing strictly after publication and includes cases never admitted by
   the dated matcher. P1 scores each addressable KEV in the matcher union once.
3. **Queue scope.** Each inventory queue contains its own dated NVD CPE or CNA
   name matches, including false positives. P1 merges queues and can spend
   tickets across the union. The catalogue queue takes all publications from
   2021-04-14 onward, subject to dated rejection and resumption.
4. **Budget.** Daily inventory tickets are increments of the cumulative
   prior-day floor `floor(0.15 A(d-1))`, with A counted from final product
   truth. Catalogue tickets use half-even rounding of 0.15 times arrivals
   over the preceding 28 days divided by 28. P1 uses the same formula with
   first matcher admissions as arrivals, counting each CVE once. Both
   designs expire unused tickets each day.
5. **Timing and follow-up.** Inventory replay starts with an empty queue in
   January 2024. It admits cohort publications from 2024-01-01 through
   2026-08-27 at first dated match and continues through 2026-10-26. P1
   keeps those admission dates and the same replay window. The catalogue
   starts in April 2021, admits at publication, and continues to admit new
   publications after the endpoint publication cutoff. W0 and W1 use the
   same endpoint publication dates and final listing cutoff as the inventory
   baseline. The separate 60-day-per-CVE catalogue analysis is outside this
   bridge.
6. **Signal release.** The inventory arms use schema 7. The saved catalogue
   baseline uses schema 6, whose EPSS file differs from schema 7's reconstructed
   daily history. The bridge checks the saved schema-7 counterpart for equality
   of both policy schedules and daily tickets. P1 uses schema 7.

All arms use dated scores, a shared Two-tier ordering for already listed KEVs,
and the existing tie and rejection rules. Coverage requires remediation
strictly before listing. The comparisons are exploratory and descriptive.
"""


def read_json(path):
    return json.loads(path.read_text())


def bootstrap_metadata(method, seed):
    return {'method': method, 'draws': DRAW_COUNT, 'seed': seed}


def inventory_baseline(inventories, indicators, outcomes_path):
    """Reconcile the saved indicators and reproduce the exact paired median."""
    selected = {}
    expected = set()
    for inventory in inventories:
        for arm in INVENTORY_ARMS:
            key = (PRIMARY, inventory, arm)
            selected[key] = indicators[key]
            for year in ('all', *map(str, YEARS)):
                expected.add((*key, year))
    coverage = reconstruct_coverage(selected)
    checked = check_outcome_rows(outcomes_path, coverage, expected, allowed_arms=INVENTORY_ARMS)
    denominators, hits = week_counts(selected, PRIMARY, inventories, INVENTORY_ARMS)
    paired_hits = hits[:, 0, :] - hits[:, 1, :]
    names = (*POLICIES, 'difference')
    summary, _ = summarize_intervals(denominators, np.concatenate((hits, paired_hits[:, None, :]), axis=1), names)
    metrics = summary['metrics']
    contrast = metrics['difference']
    signs = (contrast['positive'], contrast['zero'], contrast['negative'])
    if (contrast['median'], signs) != (1 / 13, (172, 26, 2)):
        raise ValueError(f'A0 failed the archived paired-median check: {contrast}')
    rows = []
    for inventory, count, (cvss, two_tier) in zip(inventories, denominators.sum(axis=1),
                                                 hits.sum(axis=2), strict=True):
        rows.append((inventory, int(count), int(cvss), int(two_tier),
                     cvss / count if count else None, two_tier / count if count else None,
                     (cvss - two_tier) / count if count else None))
    totals = hits.sum(axis=(0, 2))
    cell = {'cvss_any_coverage': metrics[POLICIES[0]]['median'], 'two_tier_coverage': metrics[POLICIES[1]]['median'],
            'difference': contrast['median'], 'interval_95': contrast['interval_95'],
            'addressable': int(denominators.sum()), 'cvss_any_preempted': int(totals[0]),
            'two_tier_preempted': int(totals[1]), 'inventories': summary['inventories_with_addressable_kev'],
            'ahead': signs[0], 'level': signs[1], 'behind': signs[2],
            'bootstrap': bootstrap_metadata(INVENTORY_BOOTSTRAP, INVENTORY_SEED)}
    return cell, rows, checked


def inventory_pairs(inventories, indicators, publications):
    """Read the two matched coverage flags and the original publication day."""
    for inventory in inventories:
        cvss = indicators[PRIMARY, inventory, INVENTORY_ARMS[0]]
        two_tier = indicators[PRIMARY, inventory, INVENTORY_ARMS[1]]
        for cve, (_, _, hit) in cvss.items():
            yield inventory, cve, publications[cve], hit, two_tier[cve][2]


def pair_weights(pairs):
    """Assign one total vote to each CVE across its addressable pairs."""
    multiplicities = Counter(pair[1] for pair in pairs)
    return np.fromiter((1 / multiplicities[pair[1]] for pair in pairs), dtype=float), len(multiplicities)


def pooled_coverage(publication_days, cvss, two_tier, weights, seed):
    """Use the paired week bootstrap with the same weighted ratio in each draw."""
    point, lower, upper, _ = paired_interval(cvss - two_tier, weights, publication_days,
                                             'coverage', 'week', DRAW_COUNT, seed)
    weight_sum = float(weights.sum())
    return {'cvss_any_coverage': float(cvss @ weights / weight_sum),
            'two_tier_coverage': float(two_tier @ weights / weight_sum), 'difference': point,
            'interval_95': [lower, upper], 'addressable': len(weights), 'weight_sum': weight_sum,
            'cvss_any_preempted': int(cvss.sum()), 'two_tier_preempted': int(two_tier.sum()),
            'cvss_any_weighted_hits': float(cvss @ weights), 'two_tier_weighted_hits': float(two_tier @ weights),
            'bootstrap': bootstrap_metadata(WEEK_BOOTSTRAP, seed)}


def pair_arm(pairs, weights, cve_count):
    _, _, days, cvss, two_tier = zip(*pairs, strict=True)
    cell = pooled_coverage(np.array(days), np.array(cvss), np.array(two_tier), weights, BRIDGE_SEED)
    cell['distinct_addressable_cves'] = cve_count
    rows = []
    for (inventory, cve, day, first, second), weight in zip(pairs, weights, strict=True):
        rows.append((inventory, cve, iso_day(day), first, second, float(weight)))
    return cell, rows


def restrict_endpoint(addressable, identifiers, endpoint):
    """Intersect schedule addressability with the fixed endpoint CVE IDs."""
    return addressable & np.isin(identifiers, sorted(endpoint))


def catalogue_arm(reader, schedules, seed, endpoint=None):
    """Score fixed schedules on all or a restricted set of addressable CVEs."""
    publications = reader.catalog['published']
    identifiers = reader.catalog['identifiers']
    cvss_days, tier_days = map(schedules.__getitem__, POLICIES)
    cvss = inventory_aligned_outcomes(cvss_days, publications, reader.listings)
    two_tier = inventory_aligned_outcomes(tier_days, publications, reader.listings)
    addressable = cvss.addressable
    if endpoint is not None:
        addressable = restrict_endpoint(addressable, identifiers, endpoint)
    positions = np.flatnonzero(addressable)
    cell = pooled_coverage(publications[positions], cvss.preempted[positions].astype(int),
                           two_tier.preempted[positions].astype(int), np.ones(len(positions)), seed)
    cell['distinct_addressable_cves'] = len(positions)
    rows = []
    for column in positions:
        rows.append((identifiers[column], iso_day(publications[column]), int(cvss.preempted[column]),
                     int(two_tier.preempted[column]), iso_day(reader.listings[column]),
                     iso_day(cvss_days[column]), iso_day(tier_days[column])))
    return cell, rows


def check_catalogue_baseline(cell, archive):
    """Require the full-precision archived contrast, interval, coverage and counts."""
    fields = ('addressable', 'cvss_any_preempted', 'two_tier_preempted',
              'cvss_any_coverage', 'two_tier_coverage', 'difference')
    if (any(cell[field] != archive[field] for field in fields)
            or cell['interval_95'] != [archive['lower_95'], archive['upper_95']]
            or (cell['addressable'], difference_text(cell)) != (377, '-5.0 [-8.6, -1.6]')):
        raise ValueError(f'W0 failed the archived catalogue check: {cell}')


def pooled_queue(inventories, alerts):
    """Keep the first dated admission of each CVE across sampled inventories."""
    entries = {}
    for inventory in inventories:
        for column, day in alerts.get(inventory, {}).items():
            entries[column] = min(day, entries.get(column, day))
    return entries


def pooled_runs(entries, published, first, last):
    """Build two independent schedules with one arrival per admitted CVE."""
    arrivals = np.fromiter(entries.values(), dtype=np.int32)
    tickets = inflow_capacity(arrivals, first, last, CAPACITY)
    runs = []
    for policy in POLICIES:
        arm = Arm('pooled', 'either', policy, 'dated', 15, 'Two-tier')
        runs.append(build_run('pooled', arm, entries, {}, set(), published, first, last, tickets=tickets))
    return runs


def score_pooled_queue(reader, inventories, inventory_metadata, inputs):
    stage2 = RESULTS / 'stage2'
    records, dictionary, _, stage2_digests = load_matching_inputs(reader, stage2)
    if stage2_digests != inventory_metadata['stage2']:
        raise ValueError('Stage-2 inputs differ from the archived inventory replay')
    for name, digest in stage2_digests.items():
        inputs[str(stage2 / name)] = digest
    for name in ('cache_checksums.json', 'input_provenance.json', 'truth_provenance.json', 'artifacts.json'):
        pin_file(inputs, stage2 / name)
    cohort = cohort_columns(reader)
    if len(cohort) != inventory_metadata['cohort_cves']:
        raise ValueError('The publication cohort differs from the archived inventory replay')
    alerts = first_inventory_alerts(records, cohort, dictionary, None, inventory_index(inventories), LAST)
    entries = pooled_queue(inventories, alerts['either'])
    runs = pooled_runs(entries, reader.catalog['published'], FIRST, LAST)
    replay(reader, runs, FIRST, LAST, AGE_DAYS, SEVERITY)
    schedules = {}
    included = set(reader.catalog['identifiers'][runs[0].columns])
    for run in runs:
        selected = run.remediation > 0
        dates = run.remediation[selected]
        if (np.any(dates < run.entries[selected])
                or np.any(np.bincount(dates - FIRST, minlength=len(run.tickets)) > run.tickets)):
            raise ValueError(f'Invalid pooled schedule for {run.arm.policy}')
        schedule = np.zeros_like(reader.listings)
        schedule[run.columns] = run.remediation
        schedules[run.arm.policy] = schedule
    cell, rows = catalogue_arm(reader, schedules, BRIDGE_SEED, included)
    cell['queue_cves'] = len(entries)
    cell['tickets_offered'] = int(runs[0].tickets.sum())
    cell['cvss_any_remediated'] = int(np.count_nonzero(runs[0].remediation))
    cell['two_tier_remediated'] = int(np.count_nonzero(runs[1].remediation))
    return cell, rows


def pin_file(inputs, path, expected=None):
    digest = sha256_file(path) if expected is None else verify_file(path, expected)
    inputs[str(path)] = digest


def pin_release(inputs, reader):
    inputs[str(reader.directory / 'manifest.json')] = reader.digest
    for name, digest in reader.manifest['files'].items():
        inputs[str(reader.directory / name)] = digest


def load_catalogue(inputs):
    artifacts = ARCHIVE / 'artifacts.json'
    pin_file(inputs, artifacts)
    expected = read_json(artifacts)['sha256']
    for name in ('run.json', 'schedules.npz', 'capacities.npz'):
        pin_file(inputs, ARCHIVE / name, expected[name])
    metadata = read_json(ARCHIVE / 'run.json')
    reader = SignalReader(RESULTS / 'evidence/release', metadata['release_manifest_sha256'])
    pin_release(inputs, reader)
    schedules, capacities = saved_schedules(reader)
    return reader, schedules[CAPACITY], capacities[CAPACITY]


def check_score_release(reader, schedules, tickets, inputs):
    """Check the corrected-release counterpart on the same replay and endpoint IDs."""
    archive = RESULTS / 'epss/vulrg'
    for name in ('run.json', 'schedules.npz', 'capacities.npz'):
        pin_file(inputs, archive / name)
    if read_json(archive / 'run.json')['release_manifest_sha256'] != reader.digest:
        raise ValueError('The schema-7 schedule archive uses a different release')
    with np.load(archive / 'schedules.npz', allow_pickle=False) as saved:
        if not np.array_equal(saved['identifiers'], reader.catalog['identifiers']):
            raise ValueError('The schema-7 schedule IDs differ')
        for policy in POLICIES:
            matches = (saved['policies'] == policy) & (saved['fractions'] == CAPACITY)
            match, = np.flatnonzero(matches)
            if not np.array_equal(saved['remediation_days'][match], schedules[policy]):
                raise ValueError(f'The schema-7 schedule differs for {policy}')
    with np.load(archive / 'capacities.npz', allow_pickle=False) as saved:
        if not np.array_equal(saved[str(CAPACITY)], tickets):
            raise ValueError('The schema-7 ticket schedule differs')


def iso_day(day):
    return date.fromordinal(int(day)).isoformat() if day else ''


def difference_text(cell):
    lower, upper = cell['interval_95']
    return f"{100 * cell['difference']:+.1f} [{100 * lower:+.1f}, {100 * upper:+.1f}]"


def write_report(path, summary):
    cells = summary['arms']
    lines = [
        DESIGN, '## Baseline checks', '',
        f"A0 reproduced +7.7 pp with 172 inventories ahead, 26 tied, and 2 behind. "
        f"The saved pair indicators agreed exactly with all {summary['inventory_cells_checked']:,} "
        "archived inventory-policy cells, including publication-year cells.",
        '', 'W0 reproduced −5.0 pp [−8.6, −1.6] over 377 CVEs, matching the archived '
        'contrast, interval and counts at full precision. The schema-7 saved schedules '
        'and daily tickets matched the two schema-6 arms exactly.',
        '', '## Arms', '',
        'Differences subtract Two-tier from CVSS-any. A0 reports each policy’s median '
        'coverage and the median of the paired differences. A2 pools all pairs. A1 '
        'gives each CVE one total vote. Intervals are paired 95% bootstrap percentile '
        'intervals using 10,000 draws and the seeds shown below.', '',
        '| Arm | Addressable units | CVSS-any | Two-tier | Difference, pp [95% CI] | Bootstrap |',
        '| --- | ---: | ---: | ---: | ---: | --- |',
    ]
    for arm, label in zip(ARMS, LABELS, strict=True):
        cell = cells[arm]
        units = f"{cell['addressable']:,} CVEs"
        if arm in ('A0', 'A2', 'A1'):
            units = f"{cell['addressable']:,} pairs / {cell['distinct_addressable_cves']} CVEs"
        if arm == 'A0':
            units += f" / {cell['inventories']} inventories"
        bootstrap = cell['bootstrap']
        lines.append(f"| {arm} {label} | {units} | {cell['cvss_any_coverage']:.2%} | "
                     f"{cell['two_tier_coverage']:.2%} | {difference_text(cell)} | "
                     f"{bootstrap['method']}, seed {bootstrap['seed']} |")
    lines.extend(('', '## Interpretation', '', *interpretation(cells), '',
                  f"All six arms completed in {summary['runtime_seconds']:.1f} seconds. "
                  'Raw values and verified input SHA-256 digests are in [summary.json](summary.json).', ''))
    path.write_text('\n'.join(lines), encoding='utf-8')


def interpretation(cells):
    """Describe which comparisons cross zero and which design factors co-vary."""
    signs = {}
    for arm, cell in cells.items():
        delta = cell['difference']
        signs[arm] = 'positive' if delta > 0 else 'negative' if delta < 0 else 'zero'
    return (
        f"The difference is {signs['A0']} under the inventory median, {signs['A2']} under "
        f"pooled-pair coverage and {signs['A1']} with one vote per CVE. The whole-catalogue "
        f"schedules give a {signs['W1']} difference on the inventory endpoint and a "
        f"{signs['W0']} difference on the full endpoint.",
        '',
        f"The pooled queue gives a {signs['P1']} difference. P1 changes queue sharing, "
        "ticket sizing and the endpoint together relative to the inventory arms. Relative to W1 "
        "it also changes admission timing and removes the pre-2024 backlog. These comparisons "
        "show where the sign changes across the tested designs. The individual effects of queue "
        "scope, ticket sizing and admission timing remain unresolved.",
    )


def main():
    started = perf_counter()
    DESTINATION.mkdir()
    report = DESTINATION / 'REPORT.md'
    report.write_text(DESIGN, encoding='utf-8')
    inputs = {}
    inventory_path = RESULTS / 'decision_chain/inventories.json'
    inventory_pin_path = INVENTORY_ARCHIVE / 'inputs.json'
    outcomes_path = INVENTORY_ARCHIVE / 'primary_outcomes.csv'
    indicators_path = INVENTORY_ARCHIVE / 'primary_indicators.csv.gz'
    baseline_path = RESULTS / 'cvss_two_tier_gate/summary.json'
    for path in (inventory_pin_path, outcomes_path, indicators_path, baseline_path,
                 RESULTS / 'tasks/TASK_replay_design_bridge.md'):
        pin_file(inputs, path)
    inventory_metadata = read_json(inventory_pin_path)
    pin_file(inputs, inventory_path, inventory_metadata['archived_comparison_files']['inventories.json'])
    inventories = read_json(inventory_path)['sampled']
    if len(inventories) != INVENTORY_COUNT:
        raise ValueError('Unexpected size of the archived inventory sample')
    indicators = read_indicators(indicators_path)

    cells, rows = {}, {}
    cells['A0'], rows['A0'], checked = inventory_baseline(inventories, indicators, outcomes_path)
    print('A0 passed: +7.7 pp, 172 ahead, 26 tied, 2 behind', flush=True)
    catalogue, schedules, tickets = load_catalogue(inputs)
    cells['W0'], rows['W0'] = catalogue_arm(catalogue, schedules, CATALOGUE_SEED)
    check_catalogue_baseline(cells['W0'], read_json(baseline_path)['deciding_cell'])
    print('W0 passed: -5.0 [-8.6, -1.6] pp', flush=True)

    reader = SignalReader(RESULTS / 'epss/release', RELEASE_PIN)
    pin_release(inputs, reader)
    if reader.digest != inventory_metadata['release_manifest_sha256']:
        raise ValueError('The pinned release differs from the archived inventory replay')
    for name in ('catalog.npz', 'cvss.npz', 'kev.npy', 'rejections.npy'):
        if reader.manifest['files'][name] != catalogue.manifest['files'][name]:
            raise ValueError(f'Catalogue and inventory releases differ for {name}')
    if reader.rejection_pauses != catalogue.rejection_pauses:
        raise ValueError('Catalogue and inventory releases differ in rejection pauses')
    check_score_release(reader, schedules, tickets, inputs)
    del catalogue

    publications = dict(zip(reader.catalog['identifiers'], reader.catalog['published'], strict=True))
    pairs = list(inventory_pairs(inventories, indicators, publications))
    weights, cve_count = pair_weights(pairs)
    cells['A0']['distinct_addressable_cves'] = cve_count
    cells['A1'], rows['A1'] = pair_arm(pairs, weights, cve_count)
    cells['A2'], rows['A2'] = pair_arm(pairs, np.ones(len(pairs)), cve_count)
    endpoint = set(pair[1] for pair in pairs)
    cells['W1'], rows['W1'] = catalogue_arm(reader, schedules, BRIDGE_SEED, endpoint)
    if cells['W1']['addressable'] != cve_count:
        raise ValueError('The saved inventory endpoint falls outside the aligned catalogue cohort')
    print('Replaying two policies in the dated pooled queue', flush=True)
    cells['P1'], rows['P1'] = score_pooled_queue(reader, inventories, inventory_metadata, inputs)

    fields = {'A0': ('inventory', 'addressable', 'cvss_any_preempted', 'two_tier_preempted',
                     'cvss_any_coverage', 'two_tier_coverage', 'difference'),
              'A1': (*PAIR_FIELDS, 'weight'), 'A2': (*PAIR_FIELDS, 'weight')}
    ordered_cells = {}
    for arm in ARMS:
        write_csv(DESTINATION / f'{arm}.csv', fields.get(arm, CVE_FIELDS), rows[arm])
        ordered_cells[arm] = cells[arm]
    summary = {'baseline_checks': {'A0': 'passed', 'W0': 'passed', 'catalogue_schema7_schedule_parity': True},
               'inventory_cells_checked': checked, 'capacity': CAPACITY, 'arms': ordered_cells, 'skipped': [],
               'input_sha256': inputs, 'runtime_seconds': perf_counter() - started}
    write_json(DESTINATION / 'summary.json', summary)
    write_report(report, summary)
    print(f"Finished in {summary['runtime_seconds']:.1f} seconds", flush=True)


if __name__ == '__main__':
    main()

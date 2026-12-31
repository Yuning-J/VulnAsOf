"""Check the fixed offline CVSS-any versus Two-tier gate."""
import csv
from dataclasses import replace
from datetime import date
from functools import partial
import json
from pathlib import Path
from time import perf_counter

import numpy as np

from experiments.cvss_two_tier_diagnostics import continuous_diagnostics, inventory_diagnostics
from experiments.decision_chain_inputs import FIRST, LAST, PUBLICATION_LAST, RELEASE_PIN, verify_file
from experiments.decision_chain_outcomes import YEARS
from experiments.vulrg_replay import DEFINITION, RELEASE, cohort_masks, make_run, paired_interval, simulate
from vulnasof.evaluation.outcomes import fixed_followup_outcomes, per_cve_outcomes
from vulnasof.policies.ranking import decision_priorities
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.signals.reader import SignalReader

RESULTS = Path('results')
DESTINATION = RESULTS / 'cvss_two_tier_gate'
ARCHIVE = DEFINITION.parent
DRAW_COUNT = 10_000
SEED = 20261122
CAPACITIES = (0.15, 0.20)
POLICIES = ('CVSS-any', 'Two-tier')
FOLLOW_UPS = ('sixty_day', 'inventory_aligned')
AGE_DAYS = 3
SEVERITY = 9.0


def inventory_aligned_outcomes(remediation, published, listings):
    """Select post-publication listings in the decision-chain cohort and follow-up."""
    included = (published >= FIRST) & (published <= PUBLICATION_LAST) & (listings > published)
    return per_cve_outcomes(remediation, np.where(included, listings, 0), published, LAST)


def decide_gate(cells):
    """Use the full holdout, day-of 0.15 inventory-aligned cell as the sole gate."""
    deciding = []
    for cell in cells:
        if (cell['score_clock'], cell['follow_up'], cell['cohort'], cell['capacity']) == (
                'day_of', 'inventory_aligned', 'holdout', 0.15):
            deciding.append(cell)
    cell, = deciding
    return ('pass' if cell['difference'] > 0 and cell['lower_95'] > 0 else 'fail'), cell


def saved_schedules(reader):
    """Read both common-prefix arms, retaining full-window catalogue alignment."""
    schedules = {}
    for capacity in CAPACITIES:
        schedules[capacity] = {}
    with np.load(ARCHIVE / 'schedules.npz', allow_pickle=False) as data:
        if not np.array_equal(data['identifiers'], reader.catalog['identifiers']):
            raise ValueError('Saved schedule IDs do not match the pinned catalogue')
        for policy, capacity, remediation in zip(data['policies'], data['fractions'], data['remediation_days'], strict=True):
            if policy in POLICIES and capacity in CAPACITIES:
                if policy in schedules[capacity]:
                    raise ValueError(f'Duplicate saved schedule: {policy}/{capacity}')
                if (remediation.shape != reader.listings.shape or np.max(remediation) != LAST
                        or np.any((remediation > 0) & (remediation < reader.catalog['published']))):
                    raise ValueError(f'Misaligned or incomplete saved schedule: {policy}/{capacity}')
                schedules[capacity][str(policy)] = remediation
    capacities = {}
    with np.load(ARCHIVE / 'capacities.npz', allow_pickle=False) as data:
        for capacity in CAPACITIES:
            if set(schedules[capacity]) != set(POLICIES):
                raise ValueError(f'Missing saved comparison arm: {capacity}')
            tickets = data[str(capacity)]
            days = LAST - reader.manifest['first_day'] + 1
            if tickets.shape != (days,):
                raise ValueError(f'Incomplete saved capacity schedule: {capacity}')
            for remediation in schedules[capacity].values():
                fixes = remediation[remediation > 0] - reader.manifest['first_day']
                if np.any(np.bincount(fixes, minlength=days) > tickets):
                    raise ValueError(f'Saved fixes exceed their daily tickets: {capacity}')
            capacities[capacity] = tickets
    return schedules, capacities


def score_schedules(reader, schedules, score_clock):
    """Rescore fixed schedules and bootstrap the paired coverage differences."""
    published = reader.catalog['published']
    listings = reader.listings
    cohorts = cohort_masks(reader)
    rows = []
    for follow_up in FOLLOW_UPS:
        selected = ('holdout', *map(str, YEARS))
        if follow_up == 'sixty_day':
            selected += ('pooled',)
        for capacity, schedules_at_capacity in schedules.items():
            outcomes = []
            for policy in POLICIES:
                remediation = schedules_at_capacity[policy]
                if follow_up == 'sixty_day':
                    outcomes.append(fixed_followup_outcomes(remediation, listings, published, LAST, 60))
                else:
                    outcomes.append(inventory_aligned_outcomes(remediation, published, listings))
            cvss, two_tier = outcomes
            for cohort in selected:
                labelled = cohorts[cohort] & cvss.labelled
                addressable = cvss.addressable[labelled]
                cvss_hits = cvss.preempted[labelled].astype(float)
                two_tier_hits = two_tier.preempted[labelled].astype(float)
                point, lower, upper, _ = paired_interval(cvss_hits - two_tier_hits, addressable, published[labelled],
                                                         'coverage', 'week', DRAW_COUNT, SEED)
                count = int(addressable.sum())
                rows.append({'score_clock': score_clock, 'follow_up': follow_up, 'capacity': capacity, 'cohort': cohort,
                             'labelled': int(labelled.sum()), 'addressable': count,
                             'cvss_any_preempted': int(cvss_hits.sum()), 'two_tier_preempted': int(two_tier_hits.sum()),
                             'cvss_any_coverage': float(cvss_hits.sum() / count),
                             'two_tier_coverage': float(two_tier_hits.sum() / count),
                             'difference': point, 'lower_95': lower, 'upper_95': upper})
    return rows


def verify_sixty_day(cells):
    """Reconcile rescored counts with the published continuous outcome cells."""
    with (ARCHIVE / 'outcomes.csv').open(newline='') as handle:
        archive = {}
        for row in csv.DictReader(handle):
            archive[row['policy'], float(row['capacity']), row['cohort']] = row
    for cell in cells:
        if cell['follow_up'] != 'sixty_day':
            continue
        for policy, field in zip(POLICIES, ('cvss_any_preempted', 'two_tier_preempted'), strict=True):
            row = archive[policy, cell['capacity'], cell['cohort']]
            if (cell['labelled'], cell['addressable'], cell[field]) != (
                    int(row['labelled']), int(row['addressable']), int(row['preempted'])):
                raise ValueError(f'Rescored counts disagree with the archive: {policy}/{cell}')


def snapshot_rankings(view, *, final_cvss, final_epss):
    """Supply snapshot scores to both unlisted policies and their common Two-tier prefix."""
    snapshot = replace(view, cvss=final_cvss[view.columns], epss=final_epss[view.columns])
    priorities = decision_priorities(snapshot, AGE_DAYS, SEVERITY)
    return {'CVSS-any': priorities['CVSS-any'], 'Two-tier': priorities['Two-tier']}


def snapshot_schedules(reader, capacities):
    """Use the existing continuous engine with final scores and dated eligibility."""
    schedules = {}
    runs = []
    for capacity in CAPACITIES:
        schedules[capacity] = {}
        for policy in POLICIES:
            runs.append(make_run(len(reader.listings), policy, capacity, 'inflow', 'primary', -1))
    rankings = partial(snapshot_rankings, final_cvss=reader.catalog['snapshot'], final_epss=reader.epss[-1])
    offered = simulate(reader, runs, {}, AGE_DAYS, SEVERITY, kev_first=True, extra_priorities=rankings)
    for run in runs:
        if not np.array_equal(offered[run.mode, run.fraction, run.population], capacities[run.fraction]):
            raise ValueError('Snapshot replay changed the saved ticket schedule')
        schedules[run.fraction][run.policy] = run.remediation_days
    return schedules


def difference_text(cell):
    return f"{100 * cell['difference']:+.2f} [{100 * cell['lower_95']:+.2f}, {100 * cell['upper_95']:+.2f}]"


def coverage_table(rows, score_clock):
    lines = ['| Follow-up | c | Publication cohort | Addressable | CVSS-any coverage | Two-tier coverage | Difference, pp [95% CI] |',
             '| --- | ---: | --- | ---: | ---: | ---: | ---: |']
    for row in rows:
        if row['score_clock'] == score_clock:
            lines.append(f"| `{row['follow_up']}` | {row['capacity']:.2f} | {row['cohort']} | {row['addressable']:,} | "
                         f"{row['cvss_any_coverage']:.2%} | {row['two_tier_coverage']:.2%} | {difference_text(row)} |")
    return lines


def distribution_line(label, values):
    fields = ('mean', 'min', 'p10', 'p25', 'median', 'p75', 'p90', 'max')
    stats = ' | '.join(f'{values[key]:,.1f}' for key in fields)
    return f"| {label} | {values['observations']:,} | {values['zero']:,} | {stats} |"


def diagnostic_table(inventory, continuous):
    lines = ['| Design and quantity | Observations | Zeros | Mean | Min | P10 | P25 | Median | P75 | P90 | Max |',
             '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
             distribution_line('Inventory, c = 0.15, daily tickets', inventory['daily_tickets'])]
    for policy, values in inventory['queue_at_decision'].items():
        lines.append(distribution_line(f'Inventory, c = 0.15, {policy} queue', values))
    for window, design in (('inventory_replay_days', 'Continuous, same dates'), ('full_replay', 'Continuous, full replay')):
        for entry in continuous[window]:
            label = f"{design}, c = {entry['capacity']:.2f}"
            lines.append(distribution_line(f'{label}, daily tickets', entry['daily_tickets']))
            for policy, values in entry['queue_at_decision'].items():
                lines.append(distribution_line(f'{label}, {policy} queue', values))
    return lines


def write_report(path, summary):
    deciding = summary['deciding_cell']
    inventory = summary['diagnostics']['inventory']
    pairs = inventory['coverage_pairs']
    lines = [f"# Gate {summary['gate']}", '',
             f"At c = 0.15 with day-of scores and `inventory_aligned` follow-up, the continuous 2024–2026 holdout "
             f"difference was **{difference_text(deciding)} pp** over {deciding['addressable']:,} addressable CVEs. "
             'The gate requires both a positive difference and a strictly positive lower confidence bound.', '',
             '## Day-of scores', '',
             'Both dated arms were rescored from the saved full-window VulRG schedules. The holdout covers publications '
             'from 2024-01-01 through 2026-08-27. The pooled 60-day rows also include publications from the start '
             'of continuous replay on 2021-04-14. Sixty-day follow-up includes listings through day 60 and retains '
             'same-day listings in the labelled set. The coverage denominator requires listing strictly after publication. '
             'Inventory-aligned follow-up ends on 2026-10-26.', '',
             'Differences subtract KEV-first Two-tier coverage from KEV-first CVSS-any coverage. '
             f'Intervals use {DRAW_COUNT:,} paired publication-week draws with seed {SEED}.', '',
             *coverage_table(summary['cells'], 'day_of'), '',
             '## Snapshot scores', '',
             'The existing engine replayed both continuous arms with final CVSS-any and schema-7 EPSS from 2026-10-26. '
             'The common KEV-first Two-tier prefix uses the snapshot scores with dated KEV membership, '
             'eligibility and age. All snapshot cells are descriptive.', '',
             *coverage_table(summary['cells'], 'snapshot'), '',
             '## Design diagnostic', '',
             f"Daily tickets are offered counts for all days, including zero-ticket days. Inventory observations pool "
             f"days across the {inventory['inventories']} sampled inventories. Queue lengths count eligible "
             'unremediated CVEs immediately before selection, on days with positive tickets, including empty queues. '
             'The shared date range is 2024-01-01 through 2026-10-26. The continuous queues retain their pre-2024 history.', '',
             *diagnostic_table(inventory, summary['diagnostics']['continuous']), '',
             f"Of {pairs['cvss_only']:,} addressable inventory–CVE pairs covered only by CVSS-any, "
             f"{pairs['cvss_only_within_three_days']:,} were remediated within three days of publication (days 0–3). "
             f"Two-tier alone covered {pairs['two_tier_only']:,} pairs. The diagnostic used saved continuous decisions, "
             'replayed the two dated inventory arms for complete queue and remediation timing, and reconciled '
             'the inventory pair flags and ticket totals with the saved artifacts.', '',
             f"The analysis ran in {summary['runtime_seconds']:.1f} seconds. Input SHA-256 values and raw fractions are in [summary.json](summary.json).", '']
    path.write_text('\n'.join(lines))


def main():
    started = perf_counter()
    DESTINATION.mkdir(parents=True, exist_ok=True)
    brief = RESULTS / 'tasks' / 'TASK_cvss_vs_two_tier_gate.md'
    artifacts = ARCHIVE / 'artifacts.json'
    pins = {str(brief): sha256_file(brief), str(artifacts): sha256_file(artifacts)}
    archive_pins = json.loads(artifacts.read_text())['sha256']
    for name in ('run.json', 'definition.json', 'schedules.npz', 'capacities.npz', 'outcomes.csv'):
        path = ARCHIVE / name
        pins[str(path)] = verify_file(path, archive_pins[name])
    archive = json.loads((ARCHIVE / 'run.json').read_text())
    reader = SignalReader(RESULTS / 'evidence' / 'release', archive['release_manifest_sha256'])
    snapshot_reader = SignalReader(RELEASE, RELEASE_PIN)
    for source in (reader, snapshot_reader):
        pins[str(source.directory / 'manifest.json')] = source.digest
        for name, digest in source.manifest['files'].items():
            pins[str(source.directory / name)] = digest
        if (source.manifest['last_day'] != LAST or LAST - PUBLICATION_LAST != 60
                or source.manifest['first_day'] != date(2021, 4, 14).toordinal()):
            raise ValueError('Release dates do not match the fixed replay or follow-up')
    for name in ('catalog.npz', 'kev.npy', 'rejections.npy'):
        if reader.manifest['files'][name] != snapshot_reader.manifest['files'][name]:
            raise ValueError(f'Dated and snapshot releases disagree: {name}')
    if reader.rejection_pauses != snapshot_reader.rejection_pauses or snapshot_reader.manifest['schema_version'] != 7:
        raise ValueError('Unexpected snapshot release or rejection pauses')

    schedules, capacities = saved_schedules(reader)
    cells = score_schedules(reader, schedules, 'day_of')
    verify_sixty_day(cells)
    gate, deciding = decide_gate(cells)
    print(f'Day-of rescore verified, gate {gate}: {difference_text(deciding)} pp', flush=True)
    continuous = continuous_diagnostics(reader, schedules, capacities)
    snapshot = snapshot_schedules(snapshot_reader, capacities)
    cells.extend(score_schedules(snapshot_reader, snapshot, 'snapshot'))
    inventory = inventory_diagnostics(snapshot_reader, RESULTS, pins)
    summary = {'gate': gate, 'deciding_cell': deciding, 'cells': cells,
               'bootstrap': {'unit': 'publication_week', 'draws': DRAW_COUNT, 'seed': SEED},
               'methods': {'day_of': 'rescored saved full-window VulRG schedules', 'snapshot': 'existing continuous replay'},
               'diagnostics': {'inventory': inventory, 'continuous': continuous},
               'input_sha256': pins, 'runtime_seconds': perf_counter() - started}
    write_json(DESTINATION / 'summary.json', summary)
    write_report(DESTINATION / 'REPORT.md', summary)
    print(f"Finished in {summary['runtime_seconds']:.1f} seconds", flush=True)


if __name__ == '__main__':
    main()

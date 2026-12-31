"""Replay expiry, carry-over and the age-free first tier on the fixed sample."""
from collections import Counter, defaultdict
from datetime import date
import json
from pathlib import Path
from time import perf_counter

import numpy as np

from experiments.decision_chain_executable_allowance import CAPACITY_PCT
from experiments.decision_chain_executable_inference import DRAW_COUNT, PRIMARY, summarize_intervals
from experiments.decision_chain_inputs import (
    FIRST, INVENTORY_COUNT, LAST, PUBLICATION_LAST, RELEASE_PIN, SEED, cohort_columns, inventory_index,
    load_matching_inputs, project_truth, verify_file,
)
from experiments.decision_chain_matching import first_inventory_alerts
from experiments.decision_chain_outcomes import YEARS
from experiments.decision_chain_replay import TWO_TIER_NO_AGE, Arm, build_runs, replay
from experiments.decision_chain_robustness_inference import week_counts
from experiments.decision_chain_robustness_measurements import (
    check_outcome_rows, publication_week, reconstruct_coverage,
)
from vulnasof.evaluation.outcomes import per_cve_outcomes
from vulnasof.signals.files import sha256_file, write_csv, write_json
from vulnasof.signals.reader import SignalReader

DESTINATION = Path('results/two_tier_mechanism_v1')
AGE_DAYS = 3
SEVERITY = 9.0
ARMS = (
    Arm('cvss_expire', 'either', 'CVSS-any', 'dated', CAPACITY_PCT, 'Two-tier'),
    Arm('twotier_expire', 'either', 'Two-tier', 'dated', CAPACITY_PCT, 'Two-tier'),
    Arm('cvss_carry', 'either', 'CVSS-any', 'dated', CAPACITY_PCT, 'Two-tier', carry_over=True),
    Arm('twotier_carry', 'either', 'Two-tier', 'dated', CAPACITY_PCT, 'Two-tier', carry_over=True),
    Arm('twotier_noage_expire', 'either', TWO_TIER_NO_AGE, 'dated', CAPACITY_PCT, 'Two-tier'),
)
COMPARISONS = (
    ('expiry', 'cvss_expire', 'twotier_expire'),
    ('carry_over', 'cvss_carry', 'twotier_carry'),
    ('age_free_with_expiry', 'cvss_expire', 'twotier_noage_expire'),
)


def load_runs(results, archive):
    """Use the same sampled inventories, pinned release and Stage-2 dated histories."""
    chain = results / 'decision_chain'
    stage2 = results / 'stage2'
    reader = SignalReader(results / 'epss/release', RELEASE_PIN)
    archive_inputs = archive.with_name('inputs.json')
    archived = json.loads(archive_inputs.read_text())
    if (reader.manifest['schema_version'] != 7 or reader.manifest['last_day'] != LAST
            or archived['release_manifest_sha256'] != reader.digest):
        raise ValueError('Release differs from the archived executable rankings')
    inputs = {str(reader.directory / 'manifest.json'): reader.digest}
    for name, digest in reader.manifest['files'].items():
        inputs[str(reader.directory / name)] = digest
    inventory_path = chain / 'inventories.json'
    inputs[str(inventory_path)] = verify_file(inventory_path, archived['archived_comparison_files']['inventories.json'])
    inventories = json.loads(inventory_path.read_text())['sampled']
    cohort = cohort_columns(reader)
    if len(inventories) != INVENTORY_COUNT or len(cohort) != archived['cohort_cves']:
        raise ValueError('Unexpected inventory sample or publication cohort')
    records, dictionary, _, stage2_digests = load_matching_inputs(reader, stage2)
    if stage2_digests != archived['stage2']:
        raise ValueError('Stage-2 inputs differ from the archived executable rankings')
    for name, digest in stage2_digests.items():
        inputs[str(stage2 / name)] = digest
    for path in (archive, archive_inputs, results / 'tasks/TASK_two_tier_mechanism.md',
                 stage2 / 'cache_checksums.json', stage2 / 'input_provenance.json',
                 stage2 / 'truth_provenance.json', stage2 / 'artifacts.json'):
        inputs[str(path)] = sha256_file(path)

    owners = inventory_index(inventories)
    truth, verifiable = project_truth(stage2 / 'final_truth.jsonl', cohort, owners)
    print('Verified local inputs and loaded the fixed inventory sample', flush=True)
    alerts = first_inventory_alerts(records, cohort, dictionary, None, owners, LAST)
    runs = build_runs(inventories, truth, verifiable, None, alerts, reader, FIRST, LAST, ARMS)
    return reader, inventories, runs, inputs


def measure_runs(reader, runs):
    """Collect publication weeks and coverage flags for affected, addressable pairs."""
    indicators = {}
    covered = {}
    for run in runs:
        publications = reader.catalog['published'][run.columns]
        outcomes = per_cve_outcomes(run.remediation, reader.listings[run.columns], publications, LAST)
        addressable = run.is_affected & outcomes.addressable
        hits = addressable & outcomes.preempted
        covered[run.inventory, run.arm.scenario] = hits
        cases = {}
        for index in np.flatnonzero(addressable):
            published = int(publications[index])
            cve = str(reader.catalog['identifiers'][run.columns[index]])
            cases[cve] = (publication_week(published), str(date.fromordinal(published).year), int(hits[index]))
        indicators[PRIMARY, run.inventory, run.arm.scenario] = cases
    return indicators, covered


def check_baseline(archive, inventories, coverage):
    """Compare both expiry arms exactly, including the archived year rows."""
    expected = set()
    archived_coverage = {}
    for inventory in inventories:
        for arm in ARMS[:2]:
            for year in ('all', *map(str, YEARS)):
                key = (PRIMARY, inventory, arm.name, year)
                expected.add(key)
                value = coverage.get((PRIMARY, inventory, arm.scenario, year))
                if value is not None:
                    archived_coverage[key] = value
    checked = check_outcome_rows(archive, archived_coverage, expected,
                                 allowed_arms=tuple(arm.name for arm in ARMS[:2]))
    return {'passed': True, 'inventories_checked': len(inventories),
            'all_year_inventory_arm_cells_checked': 2 * len(inventories), 'total_cells_checked': checked}


def compare(indicators, inventories):
    """Use common inventory and publication-week draws across all three contrasts."""
    arm_names = tuple(arm.scenario for arm in ARMS)
    denominators, covered = week_counts(indicators, PRIMARY, inventories, arm_names)
    contrasts = []
    names = []
    for name, cvss, two_tier in COMPARISONS:
        names.append(name)
        contrasts.append(covered[:, arm_names.index(cvss), :] - covered[:, arm_names.index(two_tier), :])
    differences = np.stack(contrasts, axis=1)
    summary, _ = summarize_intervals(denominators, np.concatenate((covered, differences), axis=1),
                                     (*arm_names, *names))
    counts = denominators.sum(axis=1)
    eligible = counts > 0
    quartiles = np.quantile(differences.sum(axis=2)[eligible] / counts[eligible, None], (0.25, 0.75), axis=0)
    metrics = summary['metrics']
    comparisons = {}
    for index, (name, cvss, two_tier) in enumerate(COMPARISONS):
        metric = metrics[name]
        comparisons[name] = {
            'cvss_arm': cvss, 'two_tier_arm': two_tier,
            'median_cvss_coverage': metrics[cvss]['median'], 'median_two_tier_coverage': metrics[two_tier]['median'],
            'paired_median_difference': metric['median'], 'paired_q25': float(quartiles[0, index]),
            'paired_q75': float(quartiles[1, index]), 'paired_interval_95': metric['interval_95'],
            'ahead': metric['positive'], 'level': metric['zero'], 'behind': metric['negative'],
        }
    bootstrap = {'method': 'two-stage inventory and shared publication-week bootstrap',
                 'draws': DRAW_COUNT, 'seed': SEED, 'publication_weeks': summary['publication_weeks'],
                 'draws_with_dropped_entries': summary['draws_with_dropped_entries']}
    return comparisons, bootstrap, summary['inventories_with_addressable_kev']


def ticket_diagnostics(runs):
    """Count fresh allowances, available tickets at selection and leftover tickets."""
    counts = defaultdict(Counter)
    for run in runs:
        fixes = run.remediation[run.remediation > 0] - FIRST
        spent = np.bincount(fixes, minlength=len(run.tickets))
        offered = run.tickets
        if run.arm.carry_over:
            spent_before_selection = np.cumsum(spent) - spent
            offered = np.cumsum(run.tickets) - spent_before_selection
        if np.any(spent > offered):
            raise ValueError(f'Ticket budget exceeded for {run.inventory}/{run.arm.scenario}')
        cells = counts[run.arm.scenario]
        cells['inventory_days'] += len(offered)
        cells['zero_new_tickets'] += int(np.count_nonzero(run.tickets == 0))
        cells['zero_tickets_offered'] += int(np.count_nonzero(offered == 0))
        cells['tickets_offered_but_unspent'] += int(np.count_nonzero(offered > spent))
    for cells in counts.values():
        for field in ('zero_new_tickets', 'zero_tickets_offered', 'tickets_offered_but_unspent'):
            cells[f'{field}_share'] = cells[field] / cells['inventory_days']
    return counts


def exclusive_pairs(by_inventory, covered, cvss_arm, two_tier_arm):
    """Yield the columns and fix dates of pairs covered only by CVSS-any."""
    for inventory, arms in by_inventory.items():
        cvss = arms[cvss_arm]
        two_tier = arms[two_tier_arm]
        if not np.array_equal(cvss.columns, two_tier.columns):
            raise ValueError(f'Queue columns differ for {inventory}/{cvss_arm}/{two_tier_arm}')
        only = covered[inventory, cvss_arm] & ~covered[inventory, two_tier_arm]
        for index in np.flatnonzero(only):
            yield inventory, int(cvss.columns[index]), int(cvss.remediation[index])


def pair_diagnostics(reader, runs, covered):
    """Cross-tab expiry pairs by remediation-day severity and count both age bands."""
    by_inventory = defaultdict(dict)
    for run in runs:
        by_inventory[run.inventory][run.arm.scenario] = run
    published = reader.catalog['published']
    expiry_by_day = defaultdict(list)
    no_tickets = 0
    for inventory, column, day in exclusive_pairs(by_inventory, covered, 'cvss_expire', 'twotier_expire'):
        publication = int(published[column])
        age = '0-3' if day - publication <= AGE_DAYS else '4+'
        expiry_by_day[day].append((column, age))
        start = publication - FIRST
        tickets = by_inventory[inventory]['twotier_expire'].tickets
        no_tickets += not tickets[start:start + AGE_DAYS + 1].any()

    cross_tab = {'0-3': {'cvss_ge_9': 0, 'cvss_lt_9': 0}, '4+': {'cvss_ge_9': 0, 'cvss_lt_9': 0}}
    missing = 0
    for day, pairs in sorted(expiry_by_day.items()):
        view = reader.view(day)
        for column, age in pairs:
            position = int(np.searchsorted(view.columns, column))
            if position == len(view.columns) or view.columns[position] != column:
                raise ValueError('CVSS-only remediation was outside the dated eligibility view')
            score = view.cvss[position, 3]
            band = 'cvss_ge_9' if score >= round(SEVERITY * 10) else 'cvss_lt_9'
            cross_tab[age][band] += 1
            missing += int(score < 0)
    expiry_count = sum(map(len, expiry_by_day.values()))
    if (expiry_count, sum(cross_tab['0-3'].values())) != (550, 189):
        raise ValueError('Expiry pair counts differ from the archived design diagnostic')

    carry_count = 0
    early_carry = 0
    for _, column, day in exclusive_pairs(by_inventory, covered, 'cvss_carry', 'twotier_carry'):
        carry_count += 1
        early_carry += int(day - published[column] <= AGE_DAYS)
    return {
        'expiry': {'cvss_only_pairs': expiry_count, 'age_by_remediation_day_cvss': cross_tab,
                   'missing_dated_cvss': missing, 'two_tier_zero_tickets_publication_through_day_3': no_tickets},
        'carry_over': {'cvss_only_pairs': carry_count, 'remediated_age_0_to_3': early_carry,
                       'remediated_age_0_to_3_share': early_carry / carry_count if carry_count else None},
    }


def write_outcomes(path, runs, coverage):
    rows = []
    for run in runs:
        arm = run.arm.scenario
        result = coverage.get((PRIMARY, run.inventory, arm, 'all'), (0, 0, None))
        rows.append((run.inventory, arm, run.arm.capacity_pct / 100, *result))
    write_csv(path, ('inventory', 'arm', 'capacity', 'addressable', 'preempted', 'coverage'), rows)


def write_report(path, summary):
    baseline = summary['baseline_check']
    bootstrap = summary['bootstrap']
    lines = [
        '# Baseline check passed', '',
        f"Both expiry arms matched the archived coverage and counts exactly for all "
        f"{baseline['inventories_checked']} inventories. The check covered "
        f"{baseline['all_year_inventory_arm_cells_checked']:,} inventory–arm cells for the full cohort and "
        f"{baseline['total_cells_checked']:,} cells including the publication-year results.", '',
        '## Coverage comparisons', '',
        f"The comparison includes {summary['inventories_with_addressable_kev']} inventories with an addressable KEV. "
        'The publication cohort runs from 2024-01-01 through 2026-08-27, with replay through 2026-10-26. '
        'Coverage counts remediation before KEV listing. Differences subtract Two-tier coverage from CVSS-any '
        'coverage within each inventory. Q25 and Q75 describe the distribution of these paired differences. '
        f"The 95% intervals use {bootstrap['draws']:,} two-stage draws of inventories and shared publication weeks "
        f"with seed {bootstrap['seed']}.", '',
        '| Comparison | CVSS-any median | Two-tier median | Paired median, pp | Q25 to Q75, pp | 95% interval, pp | Ahead / level / behind |',
        '| --- | ---: | ---: | ---: | ---: | ---: | ---: |',
    ]
    labels = ('Expiry', 'Carry-over', 'Expiry with age-free Two-tier')
    for label, cell in zip(labels, summary['comparisons'].values(), strict=True):
        lower, upper = cell['paired_interval_95']
        lines.append(
            f"| {label} | {cell['median_cvss_coverage']:.1%} | {cell['median_two_tier_coverage']:.1%} | "
            f"{100 * cell['paired_median_difference']:+.2f} | {100 * cell['paired_q25']:+.2f} to "
            f"{100 * cell['paired_q75']:+.2f} | {100 * lower:+.2f} to {100 * upper:+.2f} | "
            f"{cell['ahead']} / {cell['level']} / {cell['behind']} |"
        )
    lines.extend((
        '', '## Diagnostics', '',
        'Each ticket share uses all inventory-days for the arm. Tickets offered include any carried balance. '
        'An inventory-day counts as unspent when at least one offered ticket remains after selection.', '',
        '| Arm | Inventory-days | Zero newly issued | Zero offered | Offered with tickets left unspent |',
        '| --- | ---: | ---: | ---: | ---: |',
    ))
    for arm, cell in summary['tickets'].items():
        lines.append(f"| {arm} | {cell['inventory_days']:,} | "
                     f"{cell['zero_new_tickets_share']:.2%} ({cell['zero_new_tickets']:,}) | "
                     f"{cell['zero_tickets_offered_share']:.2%} ({cell['zero_tickets_offered']:,}) | "
                     f"{cell['tickets_offered_but_unspent_share']:.2%} ({cell['tickets_offered_but_unspent']:,}) |")
    expiry = summary['cvss_only_pairs']['expiry']
    cross_tab = expiry['age_by_remediation_day_cvss']
    lines.extend((
        '', f"Under expiry, CVSS-any alone covered {expiry['cvss_only_pairs']} inventory–CVE pairs. "
        "The table uses the highest dated CVSS score on the CVSS-any remediation day.", '',
        '| Age at remediation | CVSS ≥ 9.0 | CVSS < 9.0 |',
        '| --- | ---: | ---: |',
    ))
    for age, cells in cross_tab.items():
        lines.append(f"| {age} days | {cells['cvss_ge_9']} | {cells['cvss_lt_9']} |")
    if expiry['missing_dated_cvss']:
        lines.extend(('', f"The CVSS < 9.0 column includes {expiry['missing_dated_cvss']} pairs without a dated score."))
    lines.extend(('', f"Two-tier under expiry had zero tickets on every day from publication through day 3 for "
                  f"{expiry['two_tier_zero_tickets_publication_through_day_3']} of these pairs."))
    carry = summary['cvss_only_pairs']['carry_over']
    lines.extend(('', f"Under carry-over, CVSS-any alone covered {carry['cvss_only_pairs']} inventory–CVE pairs."))
    if carry['cvss_only_pairs']:
        lines[-1] += (f" It remediated {carry['remediated_age_0_to_3']} of them on days 0–3 "
                      f"({carry['remediated_age_0_to_3_share']:.2%}).")
    lines.extend(('', f"The run took {summary['runtime_seconds']:.1f} seconds. "
                  'Raw values and input SHA-256 digests are in [summary.json](summary.json).', ''))
    path.write_text('\n'.join(lines), encoding='utf-8')


def main():
    started = perf_counter()
    DESTINATION.mkdir()
    archive = DESTINATION.parent / 'decision_chain_executable_rankings/primary_outcomes.csv'
    reader, inventories, runs, inputs = load_runs(DESTINATION.parent, archive)
    replay(reader, runs, FIRST, LAST, AGE_DAYS, SEVERITY)
    indicators, covered = measure_runs(reader, runs)
    coverage = reconstruct_coverage(indicators)
    baseline = check_baseline(archive, inventories, coverage)
    print('Both expiry arms exactly reproduce the archived inventory coverage', flush=True)
    comparisons, bootstrap, eligible = compare(indicators, inventories)
    summary = {
        'baseline_check': baseline, 'comparisons': comparisons, 'bootstrap': bootstrap,
        'inventories_with_addressable_kev': eligible,
        'cohort': {'first_publication': date.fromordinal(FIRST).isoformat(),
                   'last_publication': date.fromordinal(PUBLICATION_LAST).isoformat(),
                   'last_replay_day': date.fromordinal(LAST).isoformat()},
        'tickets': ticket_diagnostics(runs),
        'cvss_only_pairs': pair_diagnostics(reader, runs, covered),
        'input_sha256': inputs,
    }
    write_outcomes(DESTINATION / 'outcomes.csv', runs, coverage)
    summary['runtime_seconds'] = perf_counter() - started
    write_json(DESTINATION / 'summary.json', summary)
    write_report(DESTINATION / 'REPORT.md', summary)
    print(f"Finished in {summary['runtime_seconds']:.1f} seconds", flush=True)


if __name__ == '__main__':
    main()

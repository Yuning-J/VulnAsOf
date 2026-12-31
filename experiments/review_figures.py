"""Reproduce the manuscript's review figures and describe the frozen recovery split."""
import argparse
import csv
from dataclasses import astuple, fields
from datetime import date
import json
from pathlib import Path
from statistics import median

import numpy as np

from experiments.matching_inputs import PIN, load_final_truth
from experiments.product_lag import LagOffsets, iter_lag_offsets, quartiles, read_histories, summarise_year
from experiments.review_figures_composition import (
    PRIOR_CUTOFF, PRIOR_START, audit_scored, dated_counts, final_counts, kit_identifiers,
    read_assigners, window_records,
)
from experiments.review_figures_plots import LAG_SERIES, MODEL_SWITCHES, write_plots
from experiments.stage3_inputs import CUTOFF, POST_RELEASE
from vulnasof.signals.files import sha256_file, write_csv, write_json

DESTINATION = Path('results/review_figures_v1')
LAG_SUMMARY = Path('results/product_lag/summary.json')
LAG_RELEASE = Path('results/epss/release')
EPSS_CELLS = Path('results/stage4/B_cells.csv')
CHAIN_OUTCOMES = Path('results/decision_chain/outcomes.csv')
RELEASE = Path('results/stage1b/release')
STAGE2 = Path('results/stage2')
RECORDS = STAGE2 / 'records.jsonl'
FINAL_TRUTH = STAGE2 / 'final_truth.jsonl'
KIT = Path('results/stage3/llm_kit')
MODEL_RUN = Path('results/stage3/model_run')
STRICT_SUMMARY = Path('results/stage3_strict_post_release/summary.json')
YEARS = (2024, 2025)
ARMS = (
    ('either/Two-tier/dated', 'Dated\nDated', 9.8),
    ('either/Two-tier/snapshot', 'Dated\nSnapshot', 36.3),
    ('snapshot/Two-tier/dated', 'Oracle\nDated', 14.3),
    ('snapshot/Two-tier/snapshot', 'Oracle\nSnapshot', 64.7),
)


def input_digest(path, digests, expected=None):
    name = str(path)
    if name not in digests:
        digests[name] = sha256_file(path)
    if expected is not None and digests[name] != expected:
        raise ValueError(f'Input digest mismatch for {path}')
    return digests[name]


def input_json(path, digests, expected=None):
    input_digest(path, digests, expected)
    return json.loads(path.read_text())


def check(checks, name, actual, expected):
    checks[name] = {'observed': actual, 'expected': expected, 'passed': actual == expected}


def check_values(checks, prefix, actual, expected):
    for key, value in expected.items():
        name = f'{prefix}.{key}'
        if isinstance(value, dict) and isinstance(actual[key], dict):
            check_values(checks, name, actual[key], value)
        else:
            check(checks, name, actual[key], value)


def offset_statistics(rows):
    publication_to_nvd = []
    nvd_after_cna = []
    after_listing = 0
    for row in rows:
        if row.nvd_days is None:
            continue
        publication_to_nvd.append(row.nvd_days)
        after_listing += row.nvd_days > row.kev_days
        if row.cna_adp_days is not None:
            nvd_after_cna.append(row.nvd_days - row.cna_adp_days)
    return {'lag_cohort': len(rows), 'nvd_never_named': len(rows) - len(publication_to_nvd),
            'nvd_named_after_listing': after_listing, 'after_listing_share': after_listing / len(rows) if rows else None,
            'publication_to_nvd_days': quartiles(publication_to_nvd),
            'nvd_after_cna_days': quartiles(nvd_after_cna)}


def lag_data(checks, digests):
    reference = input_json(LAG_SUMMARY, digests)
    manifest = input_json(LAG_RELEASE / 'manifest.json', digests, reference['release_manifest_sha256'])
    check(checks, 'lag.release_cutoff', date.fromordinal(manifest['last_day']).isoformat(),
          date.fromordinal(CUTOFF).isoformat())
    for filename in ('catalog.npz', 'kev.npy', 'configurations.jsonl', 'affected_products.jsonl'):
        input_digest(LAG_RELEASE / filename, digests, manifest['files'][filename])
    with np.load(LAG_RELEASE / 'catalog.npz', allow_pickle=False) as catalog:
        identifiers, published = catalog['identifiers'], catalog['published']
    listed = np.load(LAG_RELEASE / 'kev.npy', allow_pickle=False)
    cohort = {}
    for column in np.flatnonzero((listed > 0) & (listed <= CUTOFF)):
        year = date.fromordinal(int(published[column])).year
        if year in YEARS:
            cohort[int(column)] = year
    histories = read_histories(LAG_RELEASE, cohort)
    rows = list(iter_lag_offsets(cohort, histories, identifiers, published, listed, CUTOFF))
    by_year = {}
    for row in rows:
        by_year.setdefault(row.publication_year, []).append(row)
    years = {}
    reference_after_listing = reference_cohort = 0
    for frozen in reference['years']:
        expected = frozen['counts']
        year = expected['year']
        if year not in YEARS:
            continue
        counts, _, _ = summarise_year(year, cohort, histories, published, listed)
        check_values(checks, f'lag.{year}.frozen_cohort', counts, expected)
        actual = offset_statistics(by_year.get(year, ()))
        expected_offsets = {'lag_cohort': expected['lag_cohort'], 'nvd_never_named': expected['nvd_never_named'],
                            'nvd_named_after_listing': expected['nvd_named_after_listing'],
                            'after_listing_share': expected['nvd_named_after_listing'] / expected['lag_cohort'],
                            'publication_to_nvd_days': frozen['publication_to_nvd_days'],
                            'nvd_after_cna_days': frozen['nvd_after_cna_days']}
        check_values(checks, f'lag.{year}.export', actual, expected_offsets)
        years[str(year)] = actual
        reference_after_listing += expected['nvd_named_after_listing']
        reference_cohort += expected['lag_cohort']
    check(checks, 'lag.checked_publication_years', list(map(int, years)), list(YEARS))
    pooled = offset_statistics(rows)
    check(checks, 'lag.pooled.after_listing_share', pooled['after_listing_share'],
          reference_after_listing / reference_cohort)
    endpoints = {}
    for field, label, *_ in LAG_SERIES:
        observed = sum(getattr(row, field) is not None for row in rows)
        endpoints[label] = {'observed': observed, 'without_observed_event': len(rows) - observed,
                            'observed_share': observed / len(rows)}
    gap_count = sum(row.cna_adp_status == 'unknown_gap' for row in rows)
    return rows, {'publication_years': years, 'pooled': pooled, 'cdf_endpoints': endpoints,
                  'cna_adp_unknown_gap': gap_count, 'cutoff': date.fromordinal(CUTOFF).isoformat()}


def epss_data(checks, digests):
    input_digest(EPSS_CELLS, digests)
    rows = {}
    coverage_mismatches = 0
    with EPSS_CELLS.open(newline='') as handle:
        for source in csv.DictReader(handle):
            if source['label'] != 'kev' or source['method'] != 'epss_ge_0.088':
                continue
            day = source['day']
            if day in rows:
                raise ValueError(f'Duplicate EPSS decision date {day}')
            positives, captured = int(source['positives']), int(source['captured'])
            coverage = captured / positives
            coverage_mismatches += coverage != float(source['coverage'])
            rows[day] = {'decision_date': day, 'model_version': source['model_version'],
                         'positives': positives, 'captured': captured, 'coverage': coverage}
    middle = median(row['coverage'] for row in rows.values())
    check(checks, 'epss.dates', len(rows), 43)
    check(checks, 'epss.source_coverage_mismatches', coverage_mismatches, 0)
    for day, expected in (('2023-12-01', [0, 5]), ('2026-05-01', [6, 6])):
        row = rows[day]
        check(checks, f'epss.{day}.captured_and_positives', [row['captured'], row['positives']], expected)
    check(checks, 'epss.min_coverage', min(row['coverage'] for row in rows.values()), 0)
    check(checks, 'epss.max_coverage', max(row['coverage'] for row in rows.values()), 1)
    check(checks, 'epss.median_coverage_percent', round(100 * middle, 1), 33.3)
    ordered = []
    for day in sorted(rows):
        ordered.append(rows[day])
    return ordered, {'dates': len(rows), 'median_coverage': middle,
                     'model_switches': list(map(date.isoformat, MODEL_SWITCHES))}


def chain_data(checks, digests):
    input_digest(CHAIN_OUTCOMES, digests)
    by_arm = {}
    for arm, _, _ in ARMS:
        by_arm[arm] = {}
    mismatches = 0
    with CHAIN_OUTCOMES.open(newline='') as handle:
        for source in csv.DictReader(handle):
            inventory = source['inventory']
            if not inventory.startswith('sampled_') or source['scenario'] != 'primary' or source['publication_year'] != 'all':
                continue
            arm = source['arm']
            if arm not in by_arm or inventory in by_arm[arm]:
                raise ValueError(f'Unexpected or duplicate chain outcome {inventory}, {arm}')
            addressable, preempted = int(source['addressable']), int(source['preempted'])
            coverage = float(source['coverage'])
            mismatches += coverage != preempted / addressable or float(source['capacity']) != .15
            by_arm[arm][inventory] = [inventory, arm, addressable, preempted, coverage]
    check(checks, 'chain.source_coverage_or_capacity_mismatches', mismatches, 0)
    rows, distributions, labels, medians = [], [], [], []
    reference_inventories = set(by_arm[ARMS[0][0]])
    for arm, label, expected in ARMS:
        inventories = by_arm[arm]
        check(checks, f'chain.{arm}.inventories', len(inventories), 200)
        check(checks, f'chain.{arm}.inventory_set_mismatches', len(reference_inventories ^ set(inventories)), 0)
        series = []
        for inventory in sorted(inventories):
            row = inventories[inventory]
            rows.append(row)
            series.append(row[-1])
        middle = median(series)
        check(checks, f'chain.{arm}.median_coverage_percent', round(100 * middle, 1), expected)
        distributions.append(series)
        labels.append(label)
        medians.append(middle)
    return rows, distributions, labels, medians


def composition_data(checks, digests, archive):
    manifest = input_json(RELEASE / 'manifest.json', digests, PIN)
    cache = input_json(STAGE2 / 'cache_checksums.json', digests)
    check(checks, 'recovery.dated_records_release_pin', cache['release_manifest_sha256'], PIN)
    input_digest(RECORDS, digests, cache['files'][RECORDS.name])
    input_digest(FINAL_TRUTH, digests, cache['files'][FINAL_TRUTH.name])
    kit_manifest = input_json(KIT / 'manifest.json', digests)
    kit_path = KIT / 'inputs.jsonl.gz'
    input_digest(kit_path, digests, kit_manifest['files'][kit_path.name]['sha256'])
    kit = kit_identifiers(kit_path)
    check(checks, 'recovery.kit_records', len(kit), kit_manifest['counts']['records'])
    records, prior_records = window_records(RECORDS, kit)
    truth = load_final_truth(FINAL_TRUTH)
    source = input_json(RELEASE / 'product_sources.json', digests, manifest['files']['product_sources.json'])['cve_program']
    if archive is None:
        history = input_json(RELEASE / 'affected_history_sources.json', digests, manifest['files']['affected_history_sources.json'])
        archive = Path(history['clone_path']).parent / source['file']
    input_digest(archive, digests, source['sha256'])
    wanted = set()
    for record in records:
        wanted.add(record.identifier)
    assigners = read_assigners(archive, wanted)
    inclusive, inclusive_ids = final_counts(records, truth, assigners, POST_RELEASE, CUTOFF)
    strict, strict_ids = final_counts(records, truth, assigners, POST_RELEASE + 1, CUTOFF)
    audit = MODEL_RUN / 'per_cve_audit.jsonl.gz'
    input_digest(audit, digests)
    check(checks, 'recovery.from_release_day.audit_scored_id_mismatches',
          len(inclusive_ids ^ audit_scored(audit, POST_RELEASE, CUTOFF)), 0)
    check(checks, 'recovery.after_release_day.audit_scored_id_mismatches',
          len(strict_ids ^ audit_scored(audit, POST_RELEASE + 1, CUTOFF)), 0)
    reference = input_json(STRICT_SUMMARY, digests)
    for name, result in (('from_release_day', inclusive), ('after_release_day', strict)):
        check(checks, f'recovery.{name}.scored', result['with_nvd_vulnerable_triples'], reference[name]['all']['n'])
        check(checks, f'recovery.{name}.scored_kev', result['scored']['kev_listed'], reference[name]['kev']['n'])
    flow = MODEL_RUN / 'cohort_flow.csv'
    input_digest(flow, digests)
    with flow.open(newline='') as handle:
        for row in csv.DictReader(handle):
            if row['publication_year'] == 'all' and row['cohort'] == 'post_model_release':
                check(checks, 'recovery.from_release_day.flow_kit', inclusive['cves'], int(row['input']))
                check(checks, 'recovery.from_release_day.flow_truth', inclusive['with_nvd_vulnerable_triples'], int(row['truth']))
                break
        else:
            raise ValueError('The inclusive post-release row is missing from cohort_flow.csv')
    dated = {'status': 'unavailable', 'reason': 'The pinned release does not cover the comparison day.'}
    if manifest['first_day'] <= PRIOR_CUTOFF <= manifest['last_day']:
        dated = dated_counts(prior_records, kit, PRIOR_START, PRIOR_CUTOFF)
        dated['status'] = 'available'
    return {'after_release_day': strict, 'from_release_day': inclusive, 'same_window_2025': dated}


def format_share(fraction):
    return '—' if fraction is None else f'{fraction:.2%}'


def format_count_share(count, fraction):
    return f'{count:,} ({format_share(fraction)})'


def composition_lines(composition):
    lines = [
        '## Recovery kit composition',
        '',
        'The manuscript dates NIST’s change to prioritize KEV, federal and critical software to 15 April 2026.',
        '',
        'The 2026 numerator uses the final NVD vulnerable triples used for Stage 3 scoring. The 2025 numerator '
        'uses the pinned release’s dated state at 26 October 2025.',
        '',
        '| Publication window (inclusive) | Population | CVEs | With NVD vulnerable triples | Share |',
        '| --- | --- | ---: | ---: | ---: |',
    ]
    strict = composition['after_release_day']
    prior = composition['same_window_2025']
    windows = [(strict, 'Kit'), (composition['from_release_day'], 'Kit')]
    if prior['status'] == 'available':
        windows.extend(((prior['kit'], 'Kit'), (prior['catalogue'], 'Full release catalogue')))
    for window, population in windows:
        fraction = format_share(window['share_with_nvd_vulnerable_triples'])
        lines.append(f"| {window['first_day']} to {window['last_day']} | {population} | "
                     f"{window['cves']:,} | {window['with_nvd_vulnerable_triples']:,} | {fraction} |")
    lines.append('')
    if prior['status'] == 'available':
        lines.append('The 2025 kit combines a stratified sample with KEV CVEs. The 2026 kit includes every '
                     'release CVE from model release through the study cutoff. The 2025 denominators include '
                     f"{prior['kit']['unknown_nvd_state']:,} kit CVEs and "
                     f"{prior['catalogue']['unknown_nvd_state']:,} catalogue CVEs with unknown NVD state at cutoff.")
    else:
        lines.append(prior['reason'])
    lines.extend((
        '', '### KEV and CNA assigners after 14 August 2026', '',
        'Shares use the full population in each column. The table includes every CNA in either top ten. '
        'Ranks use assigner organization IDs from the pinned CVE Program snapshot.',
        '', '| Measure or CNA assigner | All kit CVEs | Scored CVEs | Kit rank | Scored rank |',
        '| --- | ---: | ---: | ---: | ---: |',
    ))
    for label, key, share_key in (('KEV-listed by 26 October 2026', 'kev_listed', 'kev_share'),
                                  ('Unknown CNA assigner', 'unknown_assigner', 'unknown_assigner_share')):
        all_cves = format_count_share(strict['kit'][key], strict['kit'][share_key])
        scored_cves = format_count_share(strict['scored'][key], strict['scored'][share_key])
        lines.append(f'| {label} | {all_cves} | {scored_cves} | — | — |')
    for row in strict['top_cna_assigners']:
        all_cves = format_count_share(row['kit_count'], row['kit_share'])
        scored_cves = format_count_share(row['scored_count'], row['scored_share'])
        kit_rank, scored_rank = row['kit_rank'] or '—', row['scored_rank'] or '—'
        lines.append(f"| {row['assigner']} | {all_cves} | {scored_cves} | {kit_rank} | {scored_rank} |")
    return lines


def write_report(path, summary, lag, epss, medians):
    checks = summary['checks']
    passed = sum(result['passed'] for result in checks.values())
    lines = ['# Review figures and recovery kit composition', '', '## Reproduction checks', '',
             f'{passed} of {len(checks)} checks passed. Expected and observed values are in [summary.json](summary.json).', '']
    for name, result in checks.items():
        if not result['passed']:
            lines.append(f"- `{name}` expected {result['expected']!r}, observed {result['observed']!r}.")
    lines.append('')
    if summary['all_reproduction_checks_passed']:
        years = lag['publication_years']
        left, right = years['2024'], years['2025']
        cna = lag['cdf_endpoints']['CNA/ADP product']
        chain = '%, '.join(f'{100 * value:.1f}' for value in medians) + '%'
        lines.extend((
            '## Figures', '',
            f"1. **Product visibility after publication.** The {lag['pooled']['lag_cohort']} CVEs in the "
            f"frozen lag cohort were published in 2024 or 2025 and listed in KEV later. The median NVD "
            f"lags were 9 days (quartiles 4.75 and 33) and 8 days (quartiles 4 and 38.5). "
            f"NVD first named a vulnerable product after KEV listing for {left['nvd_named_after_listing']}/"
            f"{left['lag_cohort']} CVEs in 2024 and {right['nvd_named_after_listing']}/{right['lag_cohort']} "
            f"in 2025, or {lag['pooled']['after_listing_share']:.1%} pooled. The CNA/ADP curve ends at "
            f"{cna['observed']}/{lag['pooled']['lag_cohort']}. An unobserved first day contributes no step. "
            f"The CSV distinguishes right censoring at {lag['cutoff']} from an unknown gap in the history.",
            f"2. **EPSS coverage by decision date.** The {epss['dates']} dates have median coverage "
            f"{epss['median_coverage']:.1%}, including 0 of 5 on 1 December 2023 and 6 of 6 on 1 May 2026. "
            'Marker area is proportional to the number of KEV positives. Dotted lines mark the switches '
            'on 17 March 2025 and 15 June 2026.',
            f'3. **Coverage by matcher and score inputs.** Median coverage is {chain} in arm order. '
            'Coverage is preempted divided by addressable. The boxes show the interquartile range '
            'across the same 200 inventories in each arm, '
            'with 1.5× IQR whiskers and points for outliers. The coverage medians appear in Table III '
            'of the local manuscript PDF.', '',
        ))
    lines.extend(composition_lines(summary['composition']))
    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')


def run(destination, archive):
    destination.mkdir(parents=False, exist_ok=False)
    checks, digests = {}, {}
    input_digest(Path('paper/main.pdf'), digests)
    lag_rows, lag = lag_data(checks, digests)
    epss_rows, epss = epss_data(checks, digests)
    chain_rows, distributions, labels, medians = chain_data(checks, digests)
    composition = composition_data(checks, digests, archive)
    passed = all(result['passed'] for result in checks.values())
    chain = {}
    for (arm, _, _), middle in zip(ARMS, medians, strict=True):
        chain[arm] = {'median_coverage': middle}
    summary = {'all_reproduction_checks_passed': passed, 'checks': checks,
               'fig_day0_gap': lag, 'fig_epss_dates': epss, 'fig_chain_2x2': chain,
               'composition': composition, 'input_sha256': digests}
    write_json(destination / 'summary.json', summary)
    write_report(destination / 'REPORT.md', summary, lag, epss, medians)
    if not passed:
        raise ValueError(f'Reproduction checks failed. See {destination / "summary.json"}')
    lag_headers = []
    for field in fields(LagOffsets):
        lag_headers.append(field.name)
    write_csv(destination / 'fig_day0_gap.csv', lag_headers, map(astuple, lag_rows))
    write_csv(destination / 'fig_epss_dates.csv', list(epss_rows[0]),
              (row.values() for row in epss_rows))
    write_csv(destination / 'fig_chain_2x2.csv', ['inventory', 'arm', 'addressable', 'preempted', 'coverage'], chain_rows)
    write_plots(destination, lag_rows, epss_rows, distributions, labels, medians)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cve-archive', type=Path, help='Local copy of the pinned CVE Program archive')
    parser.add_argument('--destination', type=Path, default=DESTINATION, help='New output directory')
    args = parser.parse_args()
    if args.destination.exists():
        parser.error(f'Destination already exists: {args.destination}')
    run(args.destination, args.cve_archive)


if __name__ == '__main__':
    main()

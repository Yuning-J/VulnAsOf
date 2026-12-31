"""Assemble the Markdown report from exact measurements and run verification."""
import argparse
import csv
import json
from pathlib import Path
import re
from shutil import copyfile
from statistics import median

POLICIES = ('Two-tier', 'CVSS-any')
ARM_LABELS = ('Dated / dated', 'Dated / snapshot', 'Snapshot / dated', 'Snapshot / snapshot',
              'Terminal / dated', 'Terminal / snapshot')
EFFECT_LABELS = ('Total', 'Matching', 'Ranking', 'Interaction', 'Field timing, dated scores',
                 'Oracle gap, dated scores', 'Field timing, snapshot scores', 'Oracle gap, snapshot scores')
FAMILY_LABELS = (
    ('size_20', '20 triples'),
    ('size_100', '100 triples'),
    ('applications', 'Applications only'),
    ('os_hardware', 'OS and hardware only'),
    ('vendor_concentrated', 'Five vendors'),
    ('uniform', 'Uniform triple weights'),
    ('capacity_20', 'Original inventories, 20% capacity'),
)
REPORT_PROVENANCE = (
    'DESIGN.md',
    'timings.json',
    'job.json',
    'fixture_tests.log',
    'tests_before.log',
    'tests_after.log',
    'preflight_replay.log',
    'preflight_matcher.log',
    'replay.log',
    'protected_before.json',
    'protected_after.json',
)


def code_location():
    """Return the commands for reproducing the study from the repository root."""
    return [
        '## Code location',
        '',
        'Run from the repository root with the pinned local inputs and a fresh output directory.',
        '',
        '```sh',
        'archive=results/decision_chain_robustness',
        'output=results/decision_chain_robustness_rerun',
        '.venv/bin/python -m experiments.decision_chain_robustness --output "$output"',
        '.venv/bin/python -m experiments.independent_decision_chain_robustness_check --output "$output" --archive "$archive"',
        '.venv/bin/python -m experiments.decision_chain_robustness_report --output "$output" --archive "$archive"',
        '```',
        '',
        'The replay and independent check print fresh timings. The report retains the archived job timings.',
    ]


def read_json(destination, filename):
    """Read one study artifact."""
    return json.loads((destination / filename).read_text())


def table_row(values):
    """Render one Markdown table row."""
    return '| ' + ' | '.join(map(str, values)) + ' |'


def percent(value, signed=False):
    """Convert a fraction to percent or percentage points."""
    if value is None or value == '':
        return '—'
    scaled = float(value) * 100
    if signed and abs(scaled) >= 0.005:
        return f'{scaled:+.2f}'
    return f'{scaled:.2f}'


def interval_tables(destination, primary):
    """Render median and interval tables with both ranking variants side by side."""
    with (destination / 'intervals.csv').open(newline='') as handle:
        by_policy = {}
        for policy in POLICIES:
            by_policy[policy] = []
        for row in csv.DictReader(handle):
            by_policy[row['policy']].append(row)
    lines = [
        '## Part A. Family medians and 95% intervals',
        '',
        f"The 200 primary inventories contain {primary['addressable_cases']:,} addressable inventory–CVE pairs across "
        f"{primary['weeks']} Monday–Sunday publication weeks. The two-stage bootstrap resampled 200 inventories and "
        f"{primary['weeks']} weeks with replacement in each of {primary['draws']:,} draws at seed {primary['seed']}. "
        'Each draw used the same week sample for both rankings, all arms and all inventories. '
        f"A zero denominator removed the inventory entry in {primary['draws_with_dropped_inventory_entries']:,} draws. "
        f"The smallest draw family contained {primary['minimum_inventory_entries_per_draw']} inventory entries, "
        'counting repeated inventories with their sampled multiplicity.',
        '',
        'Coverage is in percent. Contrasts are in percentage points and are paired within each inventory. '
        'Field timing compares terminal with dated matching. The oracle gap compares snapshot with terminal matching.',
        '',
        table_row(('Matching / score clock or contrast', 'Two-tier median [95% interval]', 'CVSS-only median [95% interval]')),
        table_row(('---', '---:', '---:')),
    ]
    for index, label in enumerate(ARM_LABELS + EFFECT_LABELS):
        signed = index >= len(ARM_LABELS)
        values = [label]
        for policy in POLICIES:
            row = by_policy[policy][index]
            values.append(f"{percent(row['median'], signed)} "
                          f"[{percent(row['lower_95'], signed)}, {percent(row['upper_95'], signed)}]")
        lines.append(table_row(values))
    lines.append('')
    for policy in POLICIES:
        summary = primary['policies'][policy]
        positive = summary['median_total_positive_draws']
        lines.append(f"- **{policy}** had a positive median total in {positive:,}/{primary['draws']:,} draws "
                     f"({percent(summary['median_total_positive_share'])}%).")
    lines.extend(['', '[Full-precision intervals](intervals.csv) · [Bootstrap summary](primary_summary.json)'])
    return lines


def sensitivity_lines(sensitivity, vendor_inventories):
    """Render the seven inventory designs with medians and exact paired signs."""
    lines = [
        '## Part B. Inventory and capacity sensitivities',
        '',
        'Coverage and contrast cells show Two-tier on the first line and CVSS-only on the second. '
        'D and S indicate dated and snapshot. '
        'The first clock in an arm is matching. Coverage is a percent. Each contrast is a percentage-point median '
        'followed by positive / zero / negative inventory counts. These comparisons are descriptive.',
        '',
        table_row(('Family', 'With addressable KEV', 'D/D', 'D/S', 'S/D', 'S/S', 'Total', 'Matching', 'Ranking', 'Interaction')),
        table_row(('---', '---:', '---:', '---:', '---:', '---:', '---:', '---:', '---:', '---:')),
    ]
    for family, label in FAMILY_LABELS:
        summaries = sensitivity[family]
        addressable = summaries[POLICIES[0]]['inventories_with_addressable_kev']
        cells = [label, f'{addressable}/200']
        metrics_by_policy = []
        for policy in POLICIES:
            summary = summaries[policy]
            if summary['inventories_with_addressable_kev'] != addressable:
                raise ValueError(f'The policies have different addressable inventory counts for {family}')
            policy_cells = []
            for metric, values in summary['metrics'].items():
                if '/' in metric:
                    policy_cells.append(percent(values['median']))
                else:
                    policy_cells.append(f"{percent(values['median'], True)} "
                                        f"({values['positive']}/{values['zero']}/{values['negative']})")
            metrics_by_policy.append(policy_cells)
        for left, right in zip(*metrics_by_policy, strict=True):
            cells.append(f'{left}<br>{right}')
        lines.append(table_row(cells))
    sizes = list(map(len, vendor_inventories.values()))
    lines.extend(['', f'The five-vendor inventories contained {min(sizes)}–{max(sizes)} triples '
                  f'(median {median(sizes):g}). Some selected vendors had fewer than ten triples.', '',
                  '[Full-precision summaries](sensitivity_summary.json) · [Inventory draws](inventories.json)'])
    return lines


def test_count(destination, filename):
    """Read unittest's passing count and timing from its log."""
    log = (destination / filename).read_text()
    match = re.search(r'^Ran (\d+) tests in (\d+\.\d+)s\n\nOK\s*$', log, re.MULTILINE)
    if match is None:
        raise ValueError(f'Passing test count missing from {filename}')
    return int(match[1]), float(match[2])


def render_report(destination, archive):
    """Combine regenerated analysis with the archived job provenance."""
    checks = read_json(destination, 'equivalence.json')
    primary = read_json(destination, 'primary_summary.json')
    sensitivity = read_json(destination, 'sensitivity_summary.json')
    inventory_draws = read_json(destination, 'inventories.json')['families']
    independent = read_json(destination, 'independent_check.json')
    timings = read_json(archive, 'timings.json')
    job = read_json(archive, 'job.json')
    before, before_seconds = test_count(archive, 'tests_before.log')
    after, after_seconds = test_count(archive, 'tests_after.log')
    fixtures, _ = test_count(archive, 'fixture_tests.log')
    if after != job['final_repository_tests'] + fixtures:
        raise ValueError('Final test run omitted repository or study tests')

    lines = [
        '# Decision chain robustness',
        '',
        f"Job ID `{job['job_id']}`.",
        '',
        'The study reuses the pinned schema-7 release, Stage 2 matcher and fixed replay from the original decision chain. '
        'The implementation details were recorded before reading coverage results. Both CVSS-only score clocks use the '
        'archived CVSS-any policy, including the common dated KEV prefix ordered by Two-tier. '
        '[Fixed design](DESIGN.md) · [Input pins](inputs.json)',
        '',
        '## Indicator equivalence',
        '',
        f"The {checks['part_a_indicators']:,} Part A indicators reproduced the addressable counts, preempted counts and "
        f"coverage fractions in all {checks['archived_core_and_cvss_cells']:,} archived Two-tier and CVSS-only core "
        f"cells across the full cohort and each publication year, and in all {checks['archived_terminal_two_tier_cells']:,} "
        'archived terminal-control cells. All 200 sampled inventories and all three named inventories were covered '
        f"by the archival check. Indicator reconstruction also matched all {checks['new_part_a_cells']:,} new Part A "
        f"cells and {checks['new_part_b_cells']:,} new Part B cells exactly.",
        '',
        '[Equivalence checks](equivalence.json) · [Part A indicators](indicators.csv.gz) · '
        '[Part A outcomes](outcomes.csv) · [Part B indicators](sensitivity_indicators.csv.gz) · '
        '[Part B outcomes](sensitivity_outcomes.csv)',
        '',
    ]
    lines.extend(interval_tables(destination, primary))
    lines.append('')
    lines.extend(sensitivity_lines(sensitivity, inventory_draws['vendor_concentrated']))
    lines.extend(['', '## Independent checks and run times', '',
                  'The independent script read the saved indicators using the Python standard library. '
                  'It reproduced all 12 primary arm medians and both size-20 median totals exactly. '
                  'Its separate 1,000-draw run used Python’s generator at the same seed for a Monte Carlo sanity check.'])
    for policy in POLICIES:
        lower, upper = independent['median_total_intervals_95'][policy]
        total = independent['size_20_median_total'][policy]
        lines.append('')
        lines.append(f"- **{policy}** had an independent primary total interval of "
                     f"[{percent(lower, True)}, {percent(upper, True)}] pp and a size-20 median total of "
                     f"{percent(total, True)} pp.")
    lines.extend([
        '',
        '[Independent check](independent_check.json)',
        '',
        table_row(('Stage', 'Seconds')),
        table_row(('---', '---:')),
        table_row(('Input verification and matching preparation', f"{timings['prepare_seconds']:.1f}")),
        table_row(('Part A replay and equivalence', f"{timings['part_a_replay_and_equivalence_seconds']:.1f}")),
        table_row(('Part A bootstrap', f"{timings['part_a_bootstrap_seconds']:.1f}")),
        table_row(('Part B replay and summaries', f"{timings['part_b_replay_and_analysis_seconds']:.1f}")),
        table_row(('Independent check', f"{independent['elapsed_seconds']:.1f}")),
        table_row((f'Baseline test suite ({before} passed)', f'{before_seconds:.1f}')),
        table_row((f'Final test suite ({after} passed, including {fixtures} study fixtures)', f'{after_seconds:.1f}')),
        '',
        f"The final checkout had {job['final_repository_tests']} repository tests. A concurrent repository commit "
        f"added {job['final_repository_tests'] - before} tests after baseline discovery. [Job metadata](job.json)",
        '',
        'Stage timings are from the completing run. Setup retries corrected the inventory serialization comparison '
        'and opened a fresh stream of the pinned Stage 2 records for terminal matching. '
        '[Inventory preflight](preflight_replay.log) · [Matcher preflight](preflight_matcher.log)',
        '',
        'The protected paths had identical recursive metadata before and after the study. '
        'The replay and checks used local files and local Git objects. The robustness job created no commit. '
        '[Before tests](tests_before.log) · [After tests](tests_after.log) · [Replay log](replay.log) · '
        '[Protected paths before](protected_before.json) · [Protected paths after](protected_after.json)',
        '',
        '## Limits',
        '',
        'The terminal CVSS-only arms have no archived outcomes for a direct cross-run check. '
        'Their coverage indicators exactly reproduce the evaluator outcomes saved by this job. '
        'Sampling weights and inventory composition are deployment proxies. '
        'The analysis measures coverage before KEV listing under the archived truth and remediation model. '
        'Actual deployment prevalence and coverage before exploitation are outside those measurements.',
    ])
    return '\n'.join([*lines, '', *code_location(), ''])


def main():
    """Write the study report with its historical provenance alongside it."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='Directory holding the regenerated artifacts')
    parser.add_argument('--archive', type=Path, required=True, help='Directory holding the original job provenance')
    args = parser.parse_args()
    if args.output.resolve() == args.archive.resolve():
        parser.error('--output and --archive must be different directories')

    report = render_report(args.output, args.archive)
    for filename in REPORT_PROVENANCE:
        copyfile(args.archive / filename, args.output / filename)
    (args.output / 'REPORT.md').write_text(report)


if __name__ == '__main__':
    main()

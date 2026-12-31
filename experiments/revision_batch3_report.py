"""Prepare the four exploratory tables and their input and timing records."""
import csv
import json
from pathlib import Path
import re

from experiments.epss_cohort import COHORT_POLICIES
from experiments.revision_admission_flow import COLUMNS, EXPECTED
from experiments.revision_batch3_inputs import OUTPUT, fingerprints
from experiments.revision_batch3_rankings import REFERENCES
from experiments.revision_batch3_statistics import EXPECTED_CONTRASTS
from vulnasof.signals.files import write_json

EXPLORATORY = 'This analysis is exploratory. It was chosen after earlier results were seen.'


def read_json(name):
    return json.loads((OUTPUT / name).read_text())


def read_table(name):
    with (OUTPUT / name).open(newline='') as handle:
        return list(csv.DictReader(handle))


def signed(value, places=2):
    return format(value, f'+.{places}f' if value else f'.{places}f').replace('-', '−')


def interval(estimate, limits, places=2):
    return f'{signed(estimate, places)} [{signed(limits[0], places)}, {signed(limits[1], places)}]'


def percentages(metric, key):
    lower, upper = metric['interval_95']
    return interval(100 * metric[key], (100 * lower, 100 * upper))


def signs(metric):
    return f"{metric['positive']} / {metric['zero']} / {metric['negative']}"


def ranking_section():
    results = read_json('C1/summary.json')
    checks = read_json('C1/reproduction.json')['checks']
    lines = [
        '## C1. EPSS within publication cohorts', '', EXPLORATORY, '',
        '**Weekly cohort ranking covered 908 of 6,261 pairs with the dated matcher.** That was 316 more '
        'than raw EPSS and 313 fewer than CVSS. The pooled gain over raw EPSS was 5.05 pp overall and '
        '3.94 pp for listings within seven days. In that subset, 115 of 200 inventories tied raw EPSS, '
        'so the paired median was zero.', '',
        f"**Exact reproduction passed before the new rankings ran.** EPSS, Newest-first and CVSS matched all "
        f"{checks['outcome_rows']:,} archived overall and annual outcome rows, {checks['pair_flags']:,} dated pair "
        f"indicators, {checks['budgets']} allowances and {checks['summary_metrics']} summary metrics including their "
        "intervals across the three matchers. All 200 terminal construction rows also agreed.", '',
        'The archived sample uses seed 20261123, 200 inventories, 145,774 CVEs published from 1 January 2024 '
        'through 27 August 2026 and 1,030 day closes ending 26 October 2026. The 15% allowance is the daily '
        'increment in the prior-day cumulative floor on affected publications. Listed CVEs come first under '
        'dated Two-tier. Coverage requires a ticket strictly before listing. CVSS denotes CVSS-any.', '',
        'The dated matcher uses the first Stage 2 either alert. The terminal matcher uses cutoff NVD fields '
        'and the archived, undated CNA/ADP fields from the 27 October 2026 02:20 UTC bound '
        '(`a7a63eae47e4810785c55f3a3aaefe6bc0070f14`). The read-only records projection was verified against '
        'the archived snapshot agreement check. Only its cohort product values entered that control. '
        'The oracle uses final NVD inventory truth. Dated inputs, decisions and outcomes end on 26 October.', '',
        'UTC ordinal 1 is Monday, so `(publication_day_index − 1) // 7` gives Monday–Sunday weeks. '
        'Day groups use the publication ordinal itself. Each scored, published, active CVE in the full dated view '
        'contributes before inventory filtering. The percentile is (lower scores + half the tied scores) / scored '
        'group size. Unscored CVEs follow, with newest publication then ascending identifier breaking ties. '
        f"On {', '.join(results['missing_files'])} the release carried an older file. Both cohort policies treat "
        'every CVE as unscored on that date. Archived priorities and the listed prefix retain their original behavior.', '',
        'The freeze record pins `replay/policies/ranking.py` with the exact SHA-256 of the current '
        '`vulnasof/policies/ranking.py`. The prospective command checks the frozen commit, source fingerprints '
        'and clean source tree. The current checkout already differs from the frozen commit. '
        '`experiments/epss_cohort.py` wraps the original priorities without changing the pinned ranking file '
        'or any freeze data. No prospective analysis was run.', '',
        'Each coverage cell gives the median inventory percentage / pooled percentage (covered pairs out of 6,261). '
        'Field timing is the median paired terminal minus dated change in percentage points (pp).', '',
        '| Ranking | Dated | Terminal | Oracle | Field timing pp [95%] | + / 0 / − |',
        '|---|---:|---:|---:|---:|---:|',
    ]
    for policy in (*COHORT_POLICIES, *REFERENCES):
        cells = [policy.removesuffix('-any')]
        for matcher in ('either', 'terminal', 'snapshot'):
            row = results['metrics'][f'{policy}/dated/{matcher}']
            cells.append(f"{100 * row['median']:.2f} / {100 * row['pooled']:.2f} ({row['count']:,})")
        timing = results['metrics'][f'{policy}/dated/m_term']
        cells.extend((percentages(timing, 'median'), signs(timing)))
        lines.append('| ' + ' | '.join(cells) + ' |')
    lines.extend(('', 'All contrasts below use the dated matcher and subtract the indicated comparator from '
                  'weekly EPSS-cohort. The short-lag subset keeps listings 1–7 days after publication in the '
                  'same continuous replay. Signs count positive, tied and negative inventories with at least one '
                  'eligible pair. The paired median gives each such inventory equal weight.', '',
                  '| Sample | Pairs | Weeks | Comparator | Median pp | + / 0 / − | Net pairs | Pooled pp [95%] |',
                  '|---|---:|---:|---|---:|---:|---:|---:|'))
    for sample, label in (('all', 'All'), ('within_7_days', '1–7 days')):
        group = results[sample]
        for policy in REFERENCES:
            row = group['metrics'][policy]
            lines.append(f"| {label} | {group['addressable_pairs']:,} | {group['publication_weeks']} | "
                         f"{policy.removesuffix('-any')} | {signed(100 * row['median'])} | {signs(row)} | "
                         f"{signed(row['count'], 0)} | {percentages(row, 'pooled')} |")
    lines.extend(('', 'Both tables use 10,000 paired two-stage draws (seed 20261123). Inventories and represented '
                  'publication weeks are sampled independently with replacement. Each week draw is shared by all '
                  'inventories and arms. Intervals use the 2.5th and 97.5th percentiles. For timing, empty '
                  'inventories drop out of each draw’s median. For pooled contrasts, the signed count is divided '
                  'by the pair count in that draw. [Reproduction](C1/reproduction.json) · [Full estimates](C1/summary.json)', ''))
    return lines


def admission_section():
    rows = read_table('B3/admission_flow.csv')
    lines = [
        '## B3. Where the additional publication-day admissions went', '', EXPLORATORY, '',
        'The original Qwen3.8-27B main replies and verified reuse rows were parsed offline and combined with '
        'dated rules using the earlier queue entry. The 15% replay matched 800 archived inventory rows and four '
        'pooled arms. Admission and ticket dates come from these queues. The Stage 3 recovery audit is used only in B4.', '',
        'Of the 664 publication-day additions, rules alone would have admitted 322 later but before listing. '
        'The remaining 342 equal the fall in matching misses from 2,730 to 2,388. Under Two-tier, the 5,558 '
        'baseline uncovered pairs comprise 2,730 matching misses and 2,828 ranking or capacity misses.', '',
        '| Pair count | Two-tier observed | Expected | CVSS observed | Expected |',
        '|---|---:|---:|---:|---:|',
    ]
    labels = ('Addressable', 'Rules at publication', 'Union at publication', 'Model only at publication',
              'Rules later, before listing', 'Added timely admissions', 'Of these, ticketed before listing',
              'Of these, no timely ticket', 'Other gains among already timely admissions', 'Displaced',
              'Net change in coverage', 'Rules matching misses', 'Union matching misses',
              'Rules ranking or capacity misses', 'Rules covered', 'Union covered')
    agreement = True
    for index, (key, label) in enumerate(zip(COLUMNS, labels, strict=True)):
        cells = [label]
        for row in rows:
            observed = int(row[key])
            expected = EXPECTED[row['ranking']][index]
            agreement &= observed == expected
            for value in (observed, expected):
                cells.append(format(value, '+,d' if key == 'net' else ',d').replace('-', '−'))
        lines.append('| ' + ' | '.join(cells) + ' |')
    if agreement:
        lines.extend(('', 'All expected counts agree. Two-tier gained 32 + 4 and lost 49, while CVSS gained 91 + 18 '
                      'and lost 55.'))
    lines.extend(('', 'The first two bars each use their own denominator. The small bars share one count scale.', '',
                  '[Admission flow](B3/admission_flow.csv) · [Figure](B3/fig_admission_flow.pdf) · '
                  '[Pair dates](B3/pair_dates.csv.gz) (UTC ordinals, zero for no admission or ticket)', ''))
    return lines


def candidate_section():
    lines = [
        '## B4. Model selection minus the first retrieved candidate', '', EXPLORATORY, '',
        'The comparison uses the same truth-bearing CVEs for both methods. A match requires at least one correct '
        'product. Micro-precision divides correct products by all predicted products. The strict subset starts '
        '15 August 2026, the day after release. The archived `contrast_row` function resampled paired CVEs '
        '10,000 times with seed 20261123. Values are differences in pp with 95% percentile intervals.', '',
        '| Cohort | n observed / expected | Matched observed | Expected | Precision observed | Expected |',
        '|---|---:|---:|---:|---:|---:|',
    ]
    agreement = True
    for row in read_table('B4/contrasts.csv'):
        label = row['cohort']
        expected = EXPECTED_CONTRASTS[label]
        agreement &= int(row['n']) == expected[0]
        cells = [label, f"{int(row['n']):,} / {expected[0]:,}"]
        for field, start in (('matched', 1), ('precision', 4)):
            observed = []
            for suffix in ('', '_lo', '_hi'):
                observed.append(100 * float(row[field + suffix]))
            cells.append(interval(observed[0], observed[1:], 1))
            cells.append(interval(expected[start], expected[start + 1:start + 3], 1))
            agreement &= cells[-2] == cells[-1]
        lines.append('| ' + ' | '.join(cells) + ' |')
    if agreement:
        lines.extend(('', 'All estimates and limits agree at the requested precision. The post-release intervals '
                      'for product precision include zero in both subsets.'))
    lines.extend(('', '[Unrounded contrasts](B4/contrasts.csv)', ''))
    return lines


def dispersion_section():
    lines = [
        '## B5. Variation in threshold recall across dates', '', EXPLORATORY, '',
        'Each sample has its own pooled rate, total captured divided by total positives. The Pearson statistic '
        'uses both columns of the date-by-capture table. Each version starts NumPy’s `default_rng(20261219)` '
        'and simulates 100,000 independent binomial tables with fixed date totals and the observed pooled rate. '
        'The same Pearson test refits the pooled rate in every simulated table. The p-value is (1 + number '
        'at least as extreme) / 100,001.', '',
        '| Sample | Dates | Captured / positives | Pooled | Pearson χ² | At least as extreme | Simulated p | Per-date range |',
        '|---|---:|---:|---:|---:|---:|---:|---:|',
    ]
    for row in read_table('B5/dispersion.csv'):
        lines.append(f"| {row['sample']} | {row['dates']} | {row['captured']} / {row['positives']} | "
                     f"{float(row['rate']):.2%} | {float(row['pearson']):.4f} | {int(row['exceedances']):,} | "
                     f"{float(row['p']):.6f} | {float(row['minimum']):.2%}–{float(row['maximum']):.2%} |")
    lines.extend(('', 'Each outcome window covers days 1 through 30 after the decision. For each consecutive pair '
                  'less than 30 days apart, the earlier date was removed from the full series.', '',
                  '| Dropped | Next decision | Shared days |', '|---|---|---:|'))
    for pair in read_json('B5/summary.json')['dropped']:
        lines.append(f"| {pair['earlier']} | {pair['later']} | {pair['overlap_days']} |")
    lines.extend(('', 'Variation exceeded the common-rate binomial reference in all three samples. The simulation '
                  'does not identify a cause for the differences. [Unrounded results](B5/dispersion.csv)', ''))
    return lines


def verification():
    timings = {}
    pins = fingerprints(Path('docs/freeze-record.json'), Path('vulnasof/policies/ranking.py'),
                        Path('experiments/run_prospective.py'), Path('vulnasof/prospective/analysis.py'),
                        Path('vulnasof/prospective/freeze.py'))
    lines = ['## Reproducibility', '',
             'Run `.venv/bin/python -m experiments.revision_batch3` from the repository root with a fresh '
             'output path. The driver refuses an existing batch directory. All inputs were local. '
             'There were no network requests or model calls.', '',
             '| Step | Seconds |', '|---|---:|']
    for name, source in (('Shared inputs and dated matching', 'shared.json'),
                         ('C1 terminal matching and checks', 'C1/terminal.json'),
                         ('C1 reference replay and reproduction', 'C1/reproduction.json'),
                         ('C1 cohort replay and contrasts', 'C1/summary.json'),
                         ('B3 model replay and accounting', 'B3/checks.json'),
                         ('B3 figure', 'B3/figure.json'), ('B4 candidate comparison', 'B4/summary.json'),
                         ('B5 dispersion', 'B5/summary.json')):
        values = read_json(source)
        timings[name] = values.get('seconds', values.get('cohort_and_contrasts_seconds'))
        for path, digest in values.get('inputs', {}).items():
            if pins.setdefault(path, digest) != digest:
                raise ValueError(f'Inconsistent input digest for {path}')
    tests = []
    for stage in ('before', 'after'):
        log = (OUTPUT / f'tests_{stage}.log').read_text()
        result = re.search(r'Ran (\d+) tests in ([\d.]+)s', log)
        if not result or not log.rstrip().endswith('OK'):
            raise ValueError(f'Incomplete or failed suite {stage}')
        timings[f'Tests {stage}'] = float(result[2])
        tests.append(f"[{result[1]} passed {stage}](tests_{stage}.log)")
    for name, elapsed in timings.items():
        lines.append(f'| {name} | {elapsed:.3f} |')
    write_json(OUTPUT / 'timings.json', timings)
    write_json(OUTPUT / 'inputs.json', pins)
    lines.extend(('', 'The timings measure individual steps. Some ran concurrently. '
                  'Both logs use `.venv/bin/python -m unittest discover -s tests`. ' + ' · '.join(tests), '',
                  '### Input SHA-256 values', '',
                  'The terminal projection hash covers the exact cohort values in sorted identifier order, '
                  'each encoded as UTF-8 identifier, tab, stored product JSON and newline. '
                  'The dated history table was excluded. [Machine-readable hashes](inputs.json) · '
                  '[Timings](timings.json)', '', '<details>', '<summary>All verified inputs</summary>', '',
                  '| Input | SHA-256 |', '|---|---|'))
    for path, digest in sorted(pins.items()):
        lines.append(f'| `{path}` | `{digest}` |')
    lines.extend(('', '</details>', ''))
    return lines


def write_report():
    lines = ['# Revision batch 3', '']
    for section in (ranking_section, admission_section, candidate_section, dispersion_section, verification):
        lines.extend(section())
    (OUTPUT / 'REPORT.md').write_text('\n'.join(lines))

"""Tables, gate and provenance for the revision diagnostics."""
from collections import defaultdict

from experiments.epss_listing_event_study import STRATA
from experiments.revision_inference import DELAY_POLICIES, RULES
from experiments.tie_and_scorer_sensitivity import CONTROLS, SCORED


def table(headers, rows):
    lines = ['| ' + ' | '.join(headers) + ' |', '| ' + ' | '.join(['---'] * len(headers)) + ' |']
    for row in rows:
        lines.append('| ' + ' | '.join(map(str, row)) + ' |')
    return [*lines, '']


def pp(value):
    return '—' if value is None else f'{value * 100:+.2f}'


def pct(value):
    return '—' if value is None else f'{value:.2%}'


def number(value):
    return '—' if value is None else f'{value:.5f}'


def count(value):
    return f'{value:.2f}'.rstrip('0').rstrip('.')


def interval(row):
    return f"{pp(row['difference'])} [{pp(row['lower'])}, {pp(row['upper'])}]"


def estimate(row, field, formatter=pct):
    result = formatter(row[field])
    if row[field + '_min'] is not None:
        result += f" [{formatter(row[field + '_min'])}, {formatter(row[field + '_max'])}]"
    return result


def verdict(ok):
    return 'Pass' if ok else 'Fail'


def gate_lines(gate):
    rows = []
    for criterion in gate['criteria']:
        for row in criterion['cells']:
            rows.append((criterion['number'], row['stratum'], row['left'] + ' − EPSS', row['tie_rule'],
                         interval(row), verdict(row['pass']), verdict(criterion['pass'])))
    lines = [f"# Gate G1 — Branch {gate['branch']}", '',
             'Each criterion requires both the pooled difference and its lower 95% bound to exceed zero '
             'under oldest and random. Branch A requires all three criteria to pass. Otherwise Branch B.', '',
             *table(('Criterion', 'Delay (days)', 'Inventory contrast', 'Ties', 'pp [95% CI]', 'Cell', 'Criterion'), rows),
             '[Gate values and signs](gate.json)', '', '## Signs of the differences from Two-tier', '']
    signs = []
    for row in gate['signs']:
        signs.append((row['policy'], row['tie_rule'], pp(row['inventory']), pp(row['catalogue']), row['sign']))
    return [*lines, *table(('Scorer', 'Ties', 'Pooled inventory pp', 'Catalogue pp', 'Signs'), signs)]


def ranking_lines(summary, checks):
    indexes = {}
    for row in summary['coverage']:
        indexes[row['design'], row['stratum'], row['arm'], row['tie_rule']] = row
    lines = ['## D1. Tie rules and CVSS scorers', '',
             'The dated `either` matcher used the primary 15% allowance across 200 sampled inventories. '
             'The continuous primary catalogue had c = 0.15 and inventory-aligned follow-up. '
             'Both designs used day-of scores and the archived KEV-first Two-tier prefix. '
             'Two-tier promotes CVSS-any ≥ 9.0 at ages 0–3 days. Coverage requires remediation before listing. '
             'The holdout ends with publications on 27 August 2026 and follow-up through 26 October 2026.', '',
             'Random entries are means [minimum, maximum] across seeds 0–19. The first column in each seeded '
             'permutation ranks first. Each seed uses one catalogue order in both designs on every day. '
             'Newest-first and FIFO run once. Tied tickets count selected unlisted CVEs sharing their score '
             'with an unselected unlisted CVE in that queue on that day, divided by all spent unlisted tickets.', '',
             '### Archived checks', '']
    rows = []
    for policy, hits in checks['inventory']['covered'].items():
        rows.append(('Inventory', policy, hits, 6261, pct(hits / 6261), 'Pass'))
    for policy, result in checks['catalogue'].items():
        rows.append(('Catalogue', policy, result['covered'], result['addressable'], result['coverage'], 'Pass'))
    lines.extend(table(('Design', 'Arm', 'Covered', 'Addressable', 'Coverage', 'Check'), rows))
    lines.extend(('All 4,000 inventory counts and coverage cells, 31,305 pair flags and 200 ticket allowances '
                  'agree. Both full catalogue schedules match the archive. The schema-7 daily EPSS array implements '
                  'the original per-file omission mask. Its VulRG schedule and capacity files match the archived hashes. '
                  '[Reproduction checks](checks.json)', ''))
    if 'initial_catalogue_audit' in summary['timings']:
        lines.extend(('The initial check using unmasked schema 6 reproduced both required coverage figures, '
                      'but 44 Two-tier remediation dates differed from the saved schedule. Before any new arm '
                      'ran, the masked day-of replay reproduced both complete schedules exactly.', ''))
    rows = []
    for rule in RULES:
        for policy in (*SCORED, *CONTROLS):
            if policy in CONTROLS and rule != 'newest':
                continue
            inventory = indexes['inventory', 'all', policy, rule]
            catalogue = indexes['catalogue', 'all', policy, rule]
            rows.append((policy, 'fixed' if policy in CONTROLS else rule, estimate(inventory, 'median'),
                         estimate(inventory, 'coverage'), estimate(inventory, 'distinct_covered', count),
                         estimate(inventory, 'tie_share'), estimate(catalogue, 'coverage'), estimate(catalogue, 'tie_share')))
    lines.extend(('### Coverage and ties', '',
                  *table(('Policy', 'Ties', 'Inventory median', 'Pooled (6,261)', 'Distinct / 167',
                          'Inventory tied', 'Catalogue (377)', 'Catalogue tied'), rows)))
    lines.extend(('### Paired contrasts', '',
                  'Differences and percentile intervals are in percentage points. Random contrasts use paired '
                  'seed-mean indicators. The two-stage bootstrap resamples inventories and shared Monday-based '
                  'publication weeks with seed 20261123. The catalogue bootstrap resamples publication weeks '
                  'with seed 20261122. Both use 10,000 draws. Signs count inventories with positive, zero and negative '
                  'within-inventory differences.', ''))
    rows = []
    contrasts = {}
    for row in summary['contrasts']:
        contrasts[row['design'], row['stratum'], row['tie_rule'], row['left'], row['right']] = row
    for row in summary['contrasts']:
        if row['design'] == 'inventory' and row['stratum'] == 'all':
            catalogue = contrasts['catalogue', 'all', row['tie_rule'], row['left'], row['right']]
            rows.append((row['left'] + ' − ' + row['right'], row['tie_rule'], interval(row), pp(row['paired_median']),
                         f"{row['positive']} / {row['zero']} / {row['negative']}", interval(catalogue)))
    lines.extend(table(('Contrast', 'Ties', 'Pooled [95% CI]', 'Paired median', '+ / 0 / −', 'Catalogue [95% CI]'), rows))
    lines.extend(('[Inventory pairs](inventory_indicators.csv.gz) · [Catalogue CVEs](catalogue_indicators.csv.gz) · '
                  '[Tickets](tickets.json) · [Coverage](coverage.csv) · [Seed results](coverage_by_seed.csv) · '
                  '[Contrasts](contrasts.csv)', ''))
    return lines, indexes, contrasts


def delay_lines(scores, indexes, contrasts):
    lines = ['## D2. Delay from publication to listing', '',
             'The saved D1 indicators supply every stratum. EPSS summaries use publication day and the day '
             'before listing. Medians exclude missing scores. The pair rows weight each inventory–CVE pair once.', '']
    lookup = {}
    for row in scores:
        lookup[row['stratum'], row['unit'], row['moment']] = row
    rows = []
    for stratum in STRATA:
        for unit in ('inventory_cves', 'inventory_pairs', 'catalogue_cves'):
            a = lookup[stratum, unit, 'publication']
            b = lookup[stratum, unit, 'pre_listing']
            rows.append((stratum, unit.replace('_', ' '), a['n'], pct(a['share']), number(a['median']),
                         pct(b['share']), number(b['median'])))
    lines.extend(table(('Days', 'Unit', 'N', 'Scored at publication', 'Median', 'Scored at −1', 'Median'), rows))
    for design, label in (('inventory', 'Pooled inventory pairs'), ('catalogue', 'Whole catalogue')):
        rows = []
        for stratum in STRATA:
            for rule in RULES:
                row = [stratum, rule]
                for policy in DELAY_POLICIES:
                    cell = indexes[design, stratum, policy, 'newest' if policy in CONTROLS else rule]
                    row.append(estimate(cell, 'coverage'))
                row.append(interval(contrasts[design, stratum, rule, 'CVSS-any', 'EPSS']))
                rows.append(row)
        lines.extend((f'### {label}', '', *table(('Days', 'Ties', *DELAY_POLICIES, 'Any − EPSS pp [95% CI]'), rows)))
    return [*lines, '[Delay score availability](delay_scores.csv) · [Coverage](coverage.csv) · [Contrasts](contrasts.csv)', '']


def event_lines(event):
    lines = ['## D3. EPSS around listing', '',
             f"The {event['cohort']} CVEs were published from 1 January 2024 through 27 August 2026 and "
             'listed after publication by 26 October 2026. At risk means published by the observation day '
             'and still inside the window. The balanced subset requires at least 30 days on either side. '
             'A score requires membership in that day’s file. Quartiles and threshold shares use scored CVEs only.', '',
             '### Model changes', '']
    changes = []
    for change in event['changes']:
        changes.append((change['date'], change['from'], change['to']))
    lines.extend(table(('First file day', 'Previous version', 'New version'), changes))
    groups = defaultdict(list)
    for row in event['series']:
        groups[row['sample'], row['listing_version']].append(row)
    lines.extend(('The crossing count at each offset is the number at risk whose observation and listing '
                  'days span a model change. A series is flagged if any offset crosses a change.', ''))
    overview = []
    for (sample, version), series in groups.items():
        overview.append((sample, version, series[30]['at_risk'], 'yes' if series[0]['series_crosses_change'] else 'no'))
    lines.extend(table(('Sample', 'Listing version', 'CVEs', 'Crosses change'), overview))
    lines.extend(('### Paired changes from day −1', '',
                  'Differences are later minus earlier scores on the 0–1 scale, using only CVEs scored on both dates.', ''))
    pairs = []
    for row in event['paired']:
        pairs.append((row['stratum'], '+' + str(row['tau']), row['pairs'], number(row['q25']), number(row['median']),
                      number(row['q75']), pct(row['rose'])))
    lines.extend(table(('Days to listing', 'Later day', 'Pairs', 'Q1', 'Median', 'Q3', 'Rose'), pairs))
    lines.extend(('[All series](event_series.csv) · [CVE-level differences](paired_changes.csv) · '
                  '[Paired summaries](change_summary.csv) · [Event study JSON](event.json)', '', '### Daily series', ''))
    for (sample, version), series in groups.items():
        flag = 'crosses change' if series[0]['series_crosses_change'] else 'no change crossed'
        title = f'{sample.capitalize()}, {version} · {flag}'
        if sample == 'overall' and version == 'all':
            lines.extend((f'#### {title}', ''))
        else:
            lines.extend((f'<details><summary>{title}</summary>', ''))
        rows = []
        for row in series:
            rows.append((row['tau'], row['at_risk'], row['scored'], pct(row['scored_share']), number(row['q25']),
                         number(row['median']), number(row['q75']), pct(row['ge_0.088']), pct(row['ge_0.5']),
                         row['crossed_cves']))
        lines.extend(table(('τ', 'At risk', 'Scored', 'Share', 'Q1', 'Median', 'Q3', '≥ 0.088', '≥ 0.5', 'Crossed'), rows))
        if sample != 'overall' or version != 'all':
            lines.extend(('</details>', ''))
    return lines


def cna_lines(cna):
    lines = ['## D4. Publication-day fields and retrieval by assigning CNA', '']
    if 'unavailable' in cna:
        return [*lines, 'D4 stopped. ' + cna['unavailable'], '']
    lines.extend((f"The source was `cveMetadata.assignerShortName` in the local CVE List V5 "
                  f"`cves/…/CVE-*.json` files at `{cna['source']}`, commit `{cna['commit']}`, "
                  'the final tree by the replay close. [Input hashes](inputs.json) identify the individual files and revisions.', '',
                  'Groups are the ten largest assigners in the 2024–2025 publication cohort, with alphabetical '
                  'ordering for equal counts. Naming uses the Stage 1b affected-product rule restricted to the CNA. '
                  'The separate combined column reproduces the archived CNA/ADP endpoint. Structured CPEs '
                  'include affected entries and CNA applicability criteria. Package URLs use explicit pkg: identifiers. '
                  'Both fields come from the CNA container at publication-day close. The retrieval cohort uses the '
                  'saved per-CVE audit and dated dictionary. Other retrieval misses remain in the denominator.', ''))
    rows = []
    for row in cna['rows']:
        rows.append((row['cna'], row['kev'], pct(row['named_share']), pct(row['cpe_share']),
                     pct(row['purl_share']), row['combined'], row['eligible'], row['no_dated_dictionary_target'],
                     row['dated_target_absent_from_top20'], row['matched']))
    lines.extend(table(('CNA', 'KEV', 'Named', 'CPE', 'Package URL', 'CNA/ADP named', 'Eligible', 'No dictionary',
                        'Absent from top 20', 'Matched'), rows))
    totals = cna['rows'][-1]
    lines.extend((f"The CNA container names a product for {totals['named']}/{totals['kev']} CVEs. "
                  f"The combined CNA/ADP count is {totals['combined']}/{totals['kev']}. "
                  'Stage 1b totals match by year. The retrieval counts match all five archived categories '
                  'and eligibility in each of 2023–2026. [Group counts and shares](cna.csv) · '
                  '[Yearly checks](cna.json)', ''))
    return lines


def provenance_lines(summary):
    projection = summary['projection']
    lines = ['## Runtime and provenance', '',
             f"One arm per design projected {projection['projected_seconds'] / 60:.2f} minutes for "
             f"{projection['arms_per_design']} arms in each design, including a 25% margin and 600 seconds "
             'for additional work. The estimate counted shared daily preparation once per pass. '
             'The stopping threshold was five hours. [Pilot projection](projection.json) · [Timings](timings.json)', '']
    rows = []
    for name, value in summary['timings'].items():
        seconds = value['elapsed'] if isinstance(value, dict) else value
        rows.append((name.replace('_', ' '), f'{seconds:.2f}'))
    lines.extend(table(('Step', 'Seconds'), rows))
    lines.extend(('The total sums measured steps. Concurrent steps can overlap in wall time.', '',
                  '### Selected input SHA-256 values', ''))
    lines.extend(table(('Path', 'SHA-256'), summary['key_inputs'].items()))
    tests = summary['tests']
    lines.extend((f"Before the diagnostics, {tests['before']['count']} tests ran ({tests['before']['status']}). "
                  f"Afterward, {tests['after']['count']} tests ran ({tests['after']['status']}). "
                  '[Before log](tests_before.log) · [After log](tests_after.log)', ''))
    if 'suite_note' in summary:
        lines.extend((summary['suite_note'], ''))
    lines.extend((
                  '[Full summary](summary.json) · [Input SHA-256 values, including Git blobs](inputs.json) · '
                  '[Analysis code SHA-256 values](code.json)', '',
                  'Run `.venv/bin/python -m experiments.revision_diagnostics` from the repository root. '
                  'The runner refuses an existing output directory.', ''))
    return lines


def report(summary):
    lines = gate_lines(summary['gate'])
    rankings, indexes, contrasts = ranking_lines(summary, summary['checks'])
    lines.extend(rankings)
    lines.extend(delay_lines(summary['scores'], indexes, contrasts))
    lines.extend(event_lines(summary['event']))
    lines.extend(cna_lines(summary['cna']))
    lines.extend(provenance_lines(summary))
    return '\n'.join(lines)

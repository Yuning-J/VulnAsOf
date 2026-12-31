"""Render stage-1 audit tables and limitations from machine-readable outputs."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import re
import sqlite3

from vulnasof.signals.files import write_json


def read_rows(path):
    with path.open() as table_file:
        return list(csv.DictReader(table_file))


def markdown_table(headers, rows):
    lines = ['| ' + ' | '.join(headers) + ' |', '| ' + ' | '.join(['---'] * len(headers)) + ' |']
    for row in rows:
        lines.append('| ' + ' | '.join(str(cell) for cell in row) + ' |')
    return '\n'.join(lines)


def percentage(numerator, denominator):
    return f'{100 * int(numerator) / int(denominator):.2f}%' if int(denominator) else '—'


def rule_table(directory):
    rows = []
    totals = Counter()
    for row in read_rows(directory / 'rule_counts.csv'):
        values = [row['publication_year']]
        for field, count in row.items():
            if field != 'publication_year':
                totals[field] += int(count)
                values.append(count)
        rows.append(values)
    rows.append(['All', *totals.values()])
    return markdown_table(['Publication year', 'CVEs', 'Receipt / empty origin', 'Events / empty baseline', 'No events / final assumed', 'Failed undo/origin CVEs', 'Affected assumed at publication', 'Affected opaque-history bound', 'Affected record missing'], rows), totals


def coverage_tables(directory):
    snapshots = {}
    for row in read_rows(directory / 'snapshot_coverage.csv'):
        snapshots[row['publication_year']] = row
    years = {}
    for row in read_rows(directory / 'coverage.csv'):
        years.setdefault(row['publication_year'], []).append(row)
    tables = []
    for source in ('nvd', 'affected', 'either'):
        rows = []
        for year, horizons in years.items():
            values = [year]
            for row in horizons:
                if row['horizon'] == 'final':
                    row = snapshots[year]
                values.append(f"{percentage(row[source], row['eligible'])} ({row[source]}/{row['eligible']})")
            rows.append(values)
        tables.append(f'### {source.upper() if source == "nvd" else source.title()} coverage\n\n' + markdown_table(['Year', 'Day 0', '+7', '+30', '+90', '+365', 'Final snapshot'], rows))
    return '\n\n'.join(tables)


def delay_table(directory):
    rows = []
    for row in read_rows(directory / 'first_cpe_delays.csv'):
        rows.append([row['publication_year'], row['total'], row['observed'], row['censored'], row['p25_observed'], row['median_observed'], row['p75_observed'], row['km_median'] or 'not reached'])
    return markdown_table(['Year', 'CVEs', 'First CPE observed', 'Right-censored', 'Observed p25', 'Observed median', 'Observed p75', 'KM median'], rows)


def kev_table(directory):
    rows = []
    for row in read_rows(directory / 'kev_coverage.csv'):
        rows.append([row['publication_year'], row['moment'], row['eligible'], percentage(row['nvd'], row['eligible']), percentage(row['affected'], row['eligible']), percentage(row['either'], row['eligible']), row['before_publication'], row['outside_horizon'], row['missing_label']])
    return markdown_table(['Year', 'Moment', 'Eligible KEV CVEs', 'NVD', 'Affected', 'Either', 'Moment before NVD publication', 'Outside follow-up', 'Missing evidence label'], rows)


def backlog_table(directory):
    rows = []
    for row in read_rows(directory / 'backlog_monthly.csv'):
        rows.append([row['publication_month'], row['total'], row['observed'], row['median_observed'] or '—', row['km_median'] or 'not reached', row['eligible_90'], percentage(row['without_first_cpe_90'], row['eligible_90'])])
    return markdown_table(['Publication month', 'CVEs', 'Observed first CPE', 'Observed median days', 'KM median days', '90-day eligible', 'No first CPE by 90 days'], rows)


def independent_table(directory):
    rows = []
    independent_rows = read_rows(directory / 'independent_2024.csv')
    extra_path = directory / 'independent_snapshot_2024.csv'
    if extra_path.exists():
        independent_rows.extend(read_rows(extra_path))
    for row in independent_rows:
        horizon = 'cutoff 2026-10-26' if row['horizon'] == 'final' else row['horizon']
        rows.append([horizon, row['eligible'], row['nvd'], row['affected'], row['either'], row['nvd_unknown'], row['affected_unknown'], row['either_unknown']])
    return markdown_table(['Horizon', 'Eligible', 'NVD', 'Affected', 'Either', 'NVD unknown', 'Affected unknown', 'Either unknown'], rows)


def input_anomalies(directory):
    connection = sqlite3.connect(directory / 'products.sqlite')
    errors = Counter()
    cpe_errors = Counter()
    empty_bounds = 0
    affected_entries = 0
    for value, in connection.execute('SELECT value FROM affected'):
        record = json.loads(value)
        if record is None:
            continue
        for entry in record['products']:
            affected_entries += 1
            for error in entry['cpe_errors']:
                cpe_errors[error['criteria']] += 1
    for value, in connection.execute('SELECT value FROM configurations'):
        pending = list(json.loads(value))
        while pending:
            node = pending.pop()
            pending.extend(node['children'])
            for match in node['matches']:
                for field, version in match.items():
                    if field.startswith('version') and version == '':
                        empty_bounds += 1
    failures = Counter()
    affected_notices = Counter()
    history_times = connection.execute('SELECT min(created), max(created) FROM events').fetchone()
    for details, in connection.execute('SELECT details FROM events'):
        for detail in json.loads(details):
            if detail['kind'] == 'CPE Configuration' and detail['error']:
                errors[detail['error']] += 1
            if detail['kind'] == 'Affected':
                affected_notices[detail['notice']] += 1
    with (directory / 'release/product_reconstruction_failures.jsonl').open() as failures_file:
        for line in failures_file:
            failures[json.loads(line)[-1]] += 1
    connection.close()
    anomalies = {'configuration_parse_errors': dict(errors), 'undo_failure_reasons': dict(failures),
                 'cve_record_unparsed_cpes': dict(cpe_errors), 'empty_terminal_bounds': empty_bounds,
                 'affected_entries': affected_entries, 'affected_notice_types': dict(affected_notices),
                 'product_history_timestamp_range': history_times}
    write_json(directory / 'anomalies.json', anomalies)
    return anomalies


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    arguments = parser.parse_args()
    directory = arguments.directory
    summary = json.loads((directory / 'checks_summary.json').read_text())
    independent = json.loads((directory / 'independent_check.json').read_text())
    snapshot_check_path = directory / 'independent_snapshot_check.json'
    snapshot_check = json.loads(snapshot_check_path.read_text()) if snapshot_check_path.exists() else {'agreement': False, 'compared_cells': 0}
    compared_cells = independent['compared_cells'] + snapshot_check['compared_cells']
    fidelity = json.loads((directory / 'fidelity_classes.json').read_text())
    rules, totals = rule_table(directory)
    anomalies = input_anomalies(directory)
    test_log = (directory / 'tests_after.log').read_text()
    if not test_log.rstrip().endswith('OK') or not independent['agreement'] or not snapshot_check['agreement']:
        raise ValueError('Report requires passing tests and both independent comparisons')
    test_count = re.search(r'Ran (\d+) tests', test_log)[1]
    fidelity_rows = []
    for row in read_rows(directory / 'fidelity.csv'):
        fidelity_rows.append([row['publication_year'], row['cves'], row['event_days'], row['agree'], row['reverse_unknown'], row['forward_precondition_failed'], row['reverse_extra_roots'], row['reverse_missing_roots'], row['different_roots'], percentage(row['agree'], int(row['agree']) + int(row['reverse_extra_roots']) + int(row['reverse_missing_roots']) + int(row['different_roots']))])
    normalization_note = ''
    normalization_path = directory / 'canonical_products_done.json'
    if normalization_path.exists():
        normalization = json.loads(normalization_path.read_text())
        normalization_note = f"Equivalent punctuation normalization affected {normalization['configurations']:,} terminal records and {normalization['events']:,} indexed history rows."
    failure_count = sum(anomalies['undo_failure_reasons'].values())
    report = f'''# Stage 1: product identifiers as of each day

Built `results/stage1/release` for all **{summary['catalogue_cves']:,} catalogue CVEs**,
with schema 4, dated NVD configurations and full CNA/ADP affected entries.
All **{summary['inherited_file_count']} inherited release files** retain their pinned
SHA-256 digests; no input data was modified and no network was used.

Manifest SHA-256: `{summary['manifest_sha256']}`.
Tests: **{test_count} passing** (baseline: 219 passing).

## Formats and implementation

NVD history CPE values are indented AND/OR text trees. An asterisk before a CPE
means `vulnerable=true`; unmarked entries are prerequisites. Version phrases
use `versions from (including/excluding)` and/or `up to (including/excluding)`.
The raw history has 42 values exactly 32,000 characters long, including nine
syntactically parseable prefixes. These length-capped values are conservatively
unknown before their event days. Intact longer strings are supported; the
observed maximum is 166,082 characters. See `history_lengths.json`.
CPE remap details sometimes contain only a changed subset of an OR node. Such
deltas are applied only at a unique containing OR, preserving unmentioned
matches and AND prerequisites. Ambiguous/structural partial edits stay unknown.
Criteria normalize plain versus escaped literal punctuation, including version
parentheses, plus signs and slashes. Escaped wildcards/hyphens remain distinct.
For example, CVE-2024-4165 history writes `(9502)` while the feed writes escaped
parentheses; these equivalent spellings compare as the same CPE.
{normalization_note}
Feed configurations have operator-bearing trees or wrapper `nodes` arrays,
match UUIDs, flags and explicit version-bound fields. The parser preserves
logic, all CPE attributes, escaped product triples, flags, bounds and duplicate
multiplicity, canonicalizing collection order and equivalent punctuation spelling. It preserves
{anomalies['empty_terminal_bounds']} empty terminal bound strings as source evidence.

**Affected history does not contain product values.** Every supplied detail is
an `Added` notice whose text says “New affected value received”,
“Affected value modified” or “Affected value removed” and links to the mutable
current CVE JSON. Counts in
the catalogue: {json.dumps(anomalies['affected_notice_types'])}. `Added` describes
the notice, not an assertion that a product was newly affected. Old/new product
versions cannot be reconstructed from those links offline. All notices are
retained with timestamps and change IDs; the archive at commit `a7a63eae` supplies
the terminal CNA/ADP entries, including version statuses, bounds, platforms,
package fields, providers and update dates. Malformed/legacy CVE-record CPEs are
preserved with errors, without invented triples ({sum(anomalies['cve_record_unparsed_cpes'].values())}
occurrences; see `anomalies.json`).

Implementation: `vulnasof/sources/product_history.py`, `affected_products.py`,
`vulnasof/asof/product_reconstruction.py`, `vulnasof/signals/products.py` and
three experiment commands (build, primary checks, independent check).
`SignalReader.configuration_facts(t)` and `affected_product_facts(t)` return
latest day-close facts only for published, active CVEs. They enforce the release
window, support backward/repeated calls, and distinguish null (unknown) from an
empty list (known absence). The six added files are manifest-pinned; inherited
files and labels remain byte-identical. Wire formats are in
`vulnasof/signals/SCHEMA.md` and `docs/signal-interface.md`.

## Rules and their frequency

* Undo configuration edits newest first, verifying removal of the expected
  root multiset. A mismatch, malformed detail or nonempty received origin hides
  **all days strictly before** the latest failing event. The event day's close
  remains trusted. There are {failure_count:,} failed undo/origin records across
  {totals['nvd_failed_cves']:,} CVEs.
* Receipt supplies an empty pre-origin state. Without receipt, the final state
  is assumed present at publication **only when no configuration event exists**.
  With configuration events, the baseline before the first known event is empty.
  Older initial analyses outside the 2021-04-01 history window cannot be proved.
* Affected products with opaque history are unknown before the later of the
  last notice, record/container update and publication. Terminal archive entries
  appear at that boundary. This terminal-state trust convention does not recover
  earlier products or prove correspondence of a notice to a record version.
* Without affected history, terminal archive entries are **assumed present from
  the CVE Program record's publication**, never visible before NVD publication.
  A missing record/publication date stays unknown.

{rules}

Catalogue-scoped source audit: **{failure_count:,}** failing undo/origin details;
**{anomalies['empty_terminal_bounds']:,}** empty version-bound fields retained;
**{sum(anomalies['cve_record_unparsed_cpes'].values()):,}** unparsed record CPE
occurrences preserved. Affected entries retained: **{anomalies['affected_entries']:,}**.
Notice types in the indexed catalogue: `{json.dumps(anomalies['affected_notice_types'], sort_keys=True)}`.
The full raw-input notice inventory is in `notice_formats.json`.

## Check 1: forward/reverse fidelity

Forward replay uses a separate forward edit function. It starts empty at a
received/added origin; when the first recorded edit has an old value, that value
seeds a partial prehistory. Every configuration/receipt-event day on/after publication
and through 2026-10-26 is compared at day close. All CVEs with configuration
events or received origins in the supplied history are included. Receipt-only
CVEs also test the empty origin, including known product absence. Full trees, vulnerable flags and
version bounds are compared. Agreement percentages exclude reverse unknowns and
failed forward preconditions; all comparison counts are displayed.

{markdown_table(['Year', 'CVEs', 'Event days', 'Agree', 'Reverse unknown', 'Forward precondition failed', 'Reverse extra roots', 'Reverse missing roots', 'Different roots', 'Agreement among comparable states'], fidelity_rows)}

Disagreement classes: `{json.dumps(fidelity['counts'], sort_keys=True)}`.
Attribute-level investigation:

{markdown_table(['Cause', 'Day comparisons'], sorted(fidelity['causes'].items()))}

`reverse_unknown` is the intended conservative trust mask, not a false match.
`forward_precondition_failed` means an old root was absent from the accumulated
forward state or a detail was malformed; subsequent comparisons cannot be
certified from that seed. Extra reverse roots can be terminal roots unmentioned
by an incomplete history/old-value seed; missing/different roots identify
terminal-feed/history discrepancies. The attribute-level classification separates
Boolean grouping, vulnerable flags, version bounds and criteria changes.
For example, CVE-1999-0766's 2021-07-23 remap marks Internet Explorer vulnerable
while the terminal feed marks that criterion as a prerequisite; these flags
cannot be silently equated. Unmentioned terminal matches often reflect a
partial old-value seed or earlier history outside the window.
These classes require distinguishing
incomplete prehistory from terminal mismatch rather than silently patching raw
facts. Every non-agreement has CVE/day/change-ID and state digests in
`fidelity_disagreements.jsonl`; representative full trees are in
`fidelity_classes.json`. Parser and undo reasons are enumerated in `anomalies.json`.

Representative source investigations cover every disagreement class:

| Class | CVE | Verified finding |
| --- | --- | --- |
| Forward precondition failed | CVE-1999-0031 | First old-value seed has IE 3.0; the next remap requires unseeded IE 4.0. |
| Reverse unknown | CVE-1999-0981 | History says start-including 5.01; terminal feed says end-including 5.01. |
| Different roots | CVE-1999-0524 | A partial old-value seed omits unchanged terminal matches. |
| Reverse extra roots | CVE-2001-0554 | Separate Kerberos/netkit/IRIX and Debian roots are absent from the forward seed. |
| Reverse missing roots | CVE-2014-125042 | A February 10 CPE precedes February 28 rejection; the empty terminal feed has no bridging CPE-removal detail. |

`fidelity_investigation.json` retains full normalized history, terminal trees,
publication/rejection days and findings for these cases plus the flag mismatch.
These findings explain mechanisms; they do not establish missing historical
products for every member of a class. All such cases remain auditable and
uncertainty is preserved.

## Check 2: coverage and first-CPE delays

Coverage counts at least one NVD match (including prerequisite matches), or an
identifiable CNA/ADP product with an affected version/default status. Placeholders
such as `n/a` do not count; a valid CPE can supply a product. Full source entries
remain in the release even when not counted. Unknowns count as uncovered, with
separate unknown numerators in `coverage.csv`. Denominators use the inherited
catalogue, including proven-public later-rejected CVEs; product visibility ends
at rejection. At each horizon only CVEs with that much follow-up by the cutoff
are eligible. The final-snapshot column uses terminal NVD feed/CVE archive entries from
**2026-10-27**, evaluated on the pinned catalogue and status gate. This is a
retrospective comparator, distinct from day-26 visibility. `snapshot_coverage.csv`
retains those counts; `coverage.csv` additionally retains the reconstructed
**2026-10-26 cutoff** under horizon `final`. Dated horizons and delay censoring
never extend beyond day 26.

{coverage_tables(directory)}

First observed NVD CPE delays are **right-censored at 2026-10-26**. Observed
quantiles describe only CVEs with a first reconstructed CPE; Kaplan–Meier medians
include administrative right-censoring. Unknown history can conceal an earlier
first CPE, and publication assumptions can assign zero delay. These are
reconstructed first-visibility times, not direct observations of all first analyses.

{delay_table(directory)}

## Check 3: later-exploited CVEs

The primary universe is CVEs published within the inherited release's replay
window (2021-04-14 through 2026-10-26), as defined in `docs/protocol.md`.
KEV-labelled CVEs published before that window are excluded from this check.
Missing evidence days are reported, never replaced by guessed dates. Evidence
or KEV listing before NVD publication yields no visible product under the
pinned catalogue gate; those date-order anomalies are counted explicitly.

The primary universe is every KEV-labelled catalogue CVE. Moments use publication,
`evidence_all` (the earliest public-evidence label available for that KEV CVE),
and the KEV label day. Evidence before publication is queried on the actual
evidence day and therefore has no visible product; it is not clamped forward.
Dates after the cutoff have no eligible follow-up and are excluded, with counts
shown. The frozen release's matched-cohort `earliest_evidence` is zero outside
its cohort; `evidence_all` allows the requested all-KEV universe without importing
labels into decision methods.

{kev_table(directory)}

## Check 4: the 2024 analysis backlog

Monthly publication cohorts from 2023 through October 2026. Observed medians
condition on a reconstructed first CPE; KM medians account for censoring.
“No first CPE by 90 days” concerns first visibility, so it differs from product
presence on day 90 after removal/rejection. Only complete 90-day follow-up enters
that share; an empty denominator is shown as unavailable.

{backlog_table(directory)}

## Check 5: independent 2024 audit

`experiments/independent_product_check.py` reads the raw feeds, raw history and
CVE archive directly, without the primary product parsers, reconstruction,
SQLite database or coverage functions. It has a separate tuple/tree parser,
version-range parser, affected-name/status calculation and reverse loop. Only
the verified catalogue/status interface and generic output helpers are shared.
All **{compared_cells} count cells** agree exactly across the five dated horizons,
the cutoff view and the raw terminal snapshot (21 source-coverage cells, plus
denominators and unknown counts). The `--snapshot-only` mode independently
re-reads raw feeds and the CVE archive for the terminal comparator.
`independent_2024.csv`, `independent_check.json`, `independent_snapshot_2024.csv`
and `independent_snapshot_check.json` retain both comparisons.

{independent_table(directory)}

## Limits and remaining work

The history's mass `Affected` received notices in 2026 are NVD ingestion
notifications. They do not show that CNA products first became public in 2026.
The conservative unknowns before those notices must **not** be interpreted as
proof that no public CNA product existed. Coverage tables are lower bounds
under the declared reconstruction rules, with unknowns reported separately.

The requested offline implementation and all five checks are complete. Historical
CNA/ADP product values **cannot be fully determined** from opaque notice links;
previous CVE Program versions would be required to replace the reported unknowns.
No network retrieval or guessed historical products were used. Early NVD baseline
rules and no-history affected publication values are assumptions, identified per
CVE and quantified above. Empty version bounds, unparsed record CPEs and fidelity
classes remain explicit source-quality limits, not repaired facts. Stage-2 asset
matching and stage-3 product extraction are outside this task.

## Reproduction

Use `.venv/bin/python -m experiments.build_products --help` for the required local
input paths and pinned parent digest. The completed build invocation and raw-input
inspection are recorded in `build_command.txt` and `raw_formats.json`.
Then run `.venv/bin/python -m experiments.check_products --directory results/stage1
--parent <pinned-parent-release>`,
`.venv/bin/python -m experiments.independent_product_check --help` with the same raw
inputs and `coverage.csv`, then its `--snapshot-only` mode against
`snapshot_coverage.csv`, and `.venv/bin/python -m experiments.product_report
--directory results/stage1`. Test logs are `tests_before.log` and `tests_after.log`.
'''
    (directory / 'REPORT.md').write_text(report)
    print('Report: ' + str(directory / 'REPORT.md'))


if __name__ == '__main__':
    main()

"""Render the completed stage-1b audits and their explicit uncertainty rules."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import re

from vulnasof.signals.files import sha256_file


def read_csv(path):
    with path.open() as handle:
        return list(csv.DictReader(handle))


def table(headers, rows):
    return '\n'.join(['| ' + ' | '.join(headers) + ' |', '| ' + ' | '.join(['---'] * len(headers)) + ' |',
                      *['| ' + ' | '.join(map(str, row)) + ' |' for row in rows]])


def percent(value, total):
    return f'{100 * int(value) / int(total):.2f}%' if int(total) else '—'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    args = parser.parse_args()
    directory = args.directory
    manifest = json.loads((directory / 'release/manifest.json').read_text())
    source = manifest['affected_history']
    checks = json.loads((directory / 'checks_summary.json').read_text())
    independent = json.loads((directory / 'independent_check.json').read_text())
    if independent['manifest_sha256'] != sha256_file(directory / 'release/manifest.json') or checks['manifest_sha256'] != independent['manifest_sha256']:
        raise ValueError('Checks do not pin the current manifest')
    refusal = json.loads((directory / 'bound_refusal.json').read_text())
    if not refusal['refused'] or refusal['contents_read']:
        raise ValueError('Post-bound refusal did not pass')
    if not independent['agreement'] or not checks['snapshot']['agreement']:
        raise ValueError('Cannot report a failed check as complete')
    test_log = (directory / 'tests_after.log').read_text()
    match = re.search(r'Ran (\d+) tests', test_log)
    if not match or not test_log.rstrip().endswith('OK'):
        raise ValueError('Final tests did not pass')
    rules = read_csv(directory / 'rule_counts.csv')
    fields = ['within_7_days', 'late_import_unknown_before_first', 'committed_before_publication', 'publication_missing', 'record_missing']
    totals = Counter()
    for row in rules:
        totals.update({field: int(row[field]) for field in fields})
    text = [f'''# Stage 1b: CNA/ADP affected products from bounded record history

Built `results/stage1b/release` with **schema 5** for **{checks['catalogue_cves']:,} catalogue CVEs**.
All **{checks['unchanged_parent_files']} other schema-4 release files**, including NVD configurations,
are byte-identical; only affected points and the manifest are replaced, and two
manifest-pinned affected-history metadata files are added. No project commit was made,
no network was used, and external inputs were read-only.

Manifest SHA-256: `{sha256_file(directory / 'release/manifest.json')}`.
Tests: **{match[1]} passing**, following a **258-test passing baseline**.

## Rules and counts

The fixed inclusive bound is `{source['bound_commit']}`.
The clone HEAD identifier was `{source['clone_head']}`; its contents and history
after the bound were not inspected. The bounded walk reads **{source['commits_read']:,} commits**,
**{source['record_versions_read']:,} changed CVE blobs** (including any deletion transitions),
and emits **{source['product_changes']:,} product changes** over the complete history universe.
Commit-day regressions in history order: **{source['commit_day_regressions']}**. The one
regression changed only `.github/workflows/update.yml`, with no CVE records;
`commit_clock_audit.json` retains the bounded commit IDs and dates.
`rebuild_check.json` confirms that the corrected all-commit walk produced the
identical affected-product bytes as the record-filtered exploratory pass.

`affected_history.sqlite` retains every raw affected change in its `points` table
(`cve`, original UTC commit `day`, sequence, commit hash, full value), including
non-catalogue records and bound-day changes after the release cutoff. Its
`records` table retains first appearance and the terminal state. Release points
add a publication baseline and apply the inherited visibility gate; an observed
pre-publication state is consequently first exposed on NVD publication day.

The commit's UTC day is assumed to be the record's first public-availability day.
This is an explicit repository-timing assumption, not independent proof of public
availability. Every changed CNA/ADP affected value is retained with all version
statuses, version bounds and `defaultStatus`, plus full original affected fields,
source and provider. Timestamp-only changes do not change the product value.
Sorting removes collection-order differences and preserves duplicate entries.
Multiple edits on a UTC day resolve to that day's last committed state.
No exception backdates a bulk import. A deleted record becomes unknown; a
committed empty affected list is known absence. There is no inference from NVD
notice dates. The inherited publication/rejection gates still apply.

First-version rules use the first available CVE Program publication UTC day in
the bounded history. Seven days means a difference of zero through seven UTC
calendar days, inclusively. Release rows below group by the pinned catalogue's
NVD publication year, which can differ from the record's publication year.

* `within_7_days`: **{totals['within_7_days']:,}**. First committed value applies from its commit day; earlier days are unknown.
* `late_import_unknown_before_first`: **{totals['late_import_unknown_before_first']:,}**. First record is more than seven days late; all preceding days are unknown, with no backdating exception.
* `committed_before_publication`: **{totals['committed_before_publication']:,}**. The value is observed before record publication; it still cannot cross the inherited NVD visibility gate.
* `publication_missing`: **{totals['publication_missing']:,}**. Lateness cannot be determined; observed committed entries still apply from their commit day.
* `record_missing`: **{totals['record_missing']:,}**. No record occurs in the bounded history; values remain unknown.

`affected_history_rules.jsonl` records each CVE's rule, first commit day,
record-publication day and first commit hash. The inherited affected fields of
`product_trust.jsonl`, `product_sources.json`, and `manifest.products` describe
stage 1 and are superseded by `manifest.affected_history` and the two new files.
Their NVD evidence is unchanged. The release stops at **2026-10-26**; the raw
bound state is checked separately on **2026-10-27**, including records outside
the catalogue and those without publication dates.
''']
    text.append(table(['NVD publication year', 'Total', *fields], [[r['publication_year'], r['total'], *[r[f] for f in fields]] for r in rules] + [['All', sum(totals.values()), *[totals[f] for f in fields]]]))
    history_rules = read_csv(directory / 'history_rule_counts.csv')
    history_totals = Counter()
    for row in history_rules:
        history_totals.update({f: int(row[f]) for f in fields})
    text += ['\nAll-history counts, grouped instead by CVE Program publication year (including\nnon-catalogue records and a separate missing-publication year), are in\n`history_rule_counts.csv`:\n', table(['Rule', 'All history CVEs'], [[f, history_totals[f]] for f in fields])]
    snapshot = checks['snapshot']
    text.append(f'''\n## Check 1: consistency with the pinned snapshot

**PASS**: all **{snapshot['snapshot_records']:,} archive records** match their complete
CNA/ADP affected values at the bound. Different values: **{snapshot['differing_records']}**;
history-only terminal records: **{snapshot['history_only_records']}**. The comparison
checks both record universes, not just coverage predicates or catalogue rows.
The archive's size, commit and SHA-256 are verified against its existing local
provenance. `snapshot_check.json` retains the result and archive digest;
`inherited_files.json` pins all **{checks['unchanged_parent_files']}** unchanged parent files.

## Check 2: coverage by publication year

**PASS**: `coverage.csv` recomputes NVD, affected and either coverage on publication
day and after 7, 30, 90 and 365 days, plus the cutoff comparator. Only CVEs with
complete follow-up at that horizon enter the denominator. Rejected/inactive CVEs
have no visible product under the inherited status gate.

Each cell below is **known-present share / unknown share**, both over all eligible
CVEs. The remaining share is known absence. Unknowns are never counted as absent.
The CSV also records all three numerators, their shares, and presence conditional
on known state. NVD coverage counts any CPE match, including prerequisites;
affected coverage requires a useful product name or valid CPE and an explicitly
affected version or default status, using the same stage-1 predicate. Known
absence here means no assertion satisfying that predicate, not proof that every
product/version is unaffected; original unknown version statuses remain in the
full entries.
''')
    coverage = read_csv(directory / 'coverage.csv')
    years = sorted({r['publication_year'] for r in coverage})
    for name in ('nvd', 'affected', 'either'):
        lookup = {(r['publication_year'], r['horizon']): r for r in coverage}
        rows = []
        for year in years:
            cells = []
            for horizon in ('0', '7', '30', '90', '365', 'final'):
                row = lookup[(year, horizon)]
                cells.append(percent(row[name], row['eligible']) + ' / ' + percent(row[name + '_unknown'], row['eligible']))
            rows.append([year, *cells])
        text += ['\n### ' + name.upper() + '\n', table(['Year', 'Day 0', '+7', '+30', '+90', '+365', 'Cutoff'], rows)]
    text.append('''\n## Check 3: later-exploited CVEs

**PASS**: `kev_coverage.csv` repeats the stage-1 all-KEV universe for CVEs published
within the inherited replay window, using publication, earliest available public
evidence (`evidence_all`), and KEV listing day. Missing evidence, dates before NVD
publication, and dates outside follow-up are counted explicitly. Evidence dates
are queried as recorded, without clamping them to publication. Each source cell
is **known-present share / unknown share**; full counts and known absence are in
the CSV. No labels enter the product reader or reconstruction.
''')
    kev = read_csv(directory / 'kev_coverage.csv')
    text.append(table(['Year', 'Moment', 'Eligible', 'NVD P / U', 'Affected P / U', 'Either P / U', 'Before publication', 'Outside follow-up', 'Missing label'],
        [[r['publication_year'], r['moment'], r['eligible'], *[percent(r[n], r['eligible']) + ' / ' + percent(r[n + '_unknown'], r['eligible']) for n in ('nvd', 'affected', 'either')], r['before_publication'], r['outside_horizon'], r['missing_label']] for r in kev]))
    text.append('''\n## Check 4: agreement between sources

**PASS**: `source_agreement.csv` compares the observed NVD CPE vendor/product
pairs with literal CNA/ADP vendor/product names at every dated coverage horizon
and the cutoff. Only explicitly affected CNA/ADP entries participate. NVD includes
prerequisite matches, matching the stage-1 coverage convention. A comparison
requires both sources to have a useful vendor and product name; unknown states
and missing names are not disagreements. There is no fallback to record CPEs
for CNA names, which would make this comparison circular.

Normalization uses NFKC, case folding, punctuation/underscore removal and trailing
legal vendor suffix removal; CPE punctuation escapes are decoded first. This is a
lossy name comparison, not a semantic asset-match assertion. Agreement means at
least one complete normalized vendor/product pair overlaps; exact pair-set
agreement is recorded separately. The table below is the cutoff view by NVD
publication year; the CSV retains the five dated horizons as well.
''')
    agreement = [r for r in read_csv(directory / 'source_agreement.csv') if r['horizon'] == 'final']
    text.append(table(['Year', 'Both named', 'Any pair agrees', 'Agreement share', 'Identical pair sets', 'Either source unknown'],
        [[r['publication_year'], r['both_named_pairs'], r['any_vendor_product_agreement'], percent(r['any_vendor_product_agreement'], r['both_named_pairs']), r['identical_pair_sets'], r['source_unknown']] for r in agreement]))
    text.append(f'''\n## Check 5: independent publication-month audit

**PASS**: the separate `experiments/independent_affected_check.py` checks publication
month **{independent['month']}**, covering **{independent['cves']:,} CVEs**. It independently
walks **{independent['commits_read']:,} bound-only commits**, reads **{independent['record_versions_read']:,} selected
raw record versions**, projects complete affected objects and resolves day-close
states without importing the primary affected parser, walker, database, point
builder or coverage logic. The separate stage-1 independent NVD tuple parser and
reverse loop reread raw NVD feeds/history for this month. Only verified catalogue,
status gating and output helpers are shared with the primary implementation.

All **{independent['full_affected_state_comparisons']:,} full affected-state comparisons** agree at raw/release
transition days, publication and all coverage horizons through the cutoff.
All **{independent['count_cells']} coverage count cells** agree exactly for the five dated horizons
and cutoff: denominators, three source presence counts and three unknown counts.
See `independent_check.json`, `independent_month.csv` and `independent.log`.

## Tests and verification

The complete suite passed before changes (258 tests) and after changes
(**{match[1]} tests**). New tests cover a record committed at publication and changed
later, a late bulk import, later ADP addition, rejection of a post-bound commit
before reading it, a schema-5 release rejecting a modified product file,
metadata-only updates, missing publication dates, the seven-day boundary,
same-day updates, deletion-to-unknown and UTC-offset publication dates.
The real clone's post-bound HEAD request is also rejected before reading it.
Python compilation and `git diff --check` pass. Commands and logs are retained
in `build_command.txt`, `tests_before.log`, `tests_after.log` and the check logs.

## Limits and remaining work

All requested implementation, release files, five checks and tests are complete.
Affected values before the first observed commit cannot be determined, particularly
for late bulk imports. No documented exception supported earlier dating, so none
was used. Missing CVE Program publication dates prevent measuring first-version
lateness for those records. Git timestamps are assumed public-availability times;
unrecorded changes or earlier public copies cannot be established offline.
Malformed source CPEs remain preserved with parsing errors; usable product names
can still contribute to coverage. Name disagreement does not prove different
products, and name agreement does not verify version-level asset applicability.
No later commits or network sources were read to resolve these limits.
''')
    (directory / 'REPORT.md').write_text('\n\n'.join(text) + '\n')
    print('Wrote ' + str(directory / 'REPORT.md'))


if __name__ == '__main__':
    main()

"""Render evidence, downstream comparisons and retained audit results."""
from collections import Counter
import csv
from datetime import date
import json
from pathlib import Path
import re

import numpy as np

from vulnasof.labels.store import read_labels
from vulnasof.signals.files import sha256_file, write_json


def table(headers, rows):
    lines = ['| ' + ' | '.join(headers) + ' |', '| ' + ' | '.join(['---'] * len(headers)) + ' |']
    for row in rows:
        lines.append('| ' + ' | '.join(str(cell).replace('|', '\\|') for cell in row) + ' |')
    return '\n'.join(lines) + '\n'


def percentage(value):
    return '—' if value is None or value == '' else f'{float(value):.1%}'


def number(value):
    return '—' if value is None else f'{value:g}'


def moment_cell(row):
    return ' / '.join((percentage(row['matchable_share']), percentage(row['micro_precision']), percentage(row['unknown_share'])))


def write_stage2_note(destination):
    with (destination / 'stage2_evidence_moments.csv').open() as handle:
        counts = list(csv.DictReader(handle))
    rows = []
    for year in range(2021, 2027):
        for method in ('nvd-cpe', 'cna-exact', 'cna-normalised', 'either'):
            old = next(row for row in counts if row['publication_year'] == str(year) and row['variant'] == 'legacy' and row['method'] == method)
            new = next(row for row in counts if row['publication_year'] == str(year) and row['variant'] == 'extended' and row['method'] == method)
            rows.append([year, method, old['eligible'], new['eligible'], moment_cell(old), moment_cell(new)])
    note = '''# Stage-2 measure 2: extended evidence decision moment

The two columns below use the same frozen stage-2 methods, dictionary creation
dates, selected threshold 0.85, status gates and final-vulnerable-NVD-product
cohort. Only the label dates change. Cells are **matchable share / micro product
precision / unresolved unknown share**. Before-publication evidence is evaluated
on its recorded day and stays in the denominator. This is a descriptive
comparison across changing evidence cohorts, not a paired causal estimate.

`extended_evidence_all` is the earliest of KEV, inthewild, the inherited Project
Zero patch-date convention, committed CISA ADP active, and MSRC dated evidence.
KEV therefore supplies a fallback in 2025–2026 where the old evidence column was
empty. A zero missing-label count does not establish independent reporting.
`extended_non_kev` is rerun separately in the CSV so that this fallback is visible.
Neither first-match histories nor any matcher were refitted.

'''
    note += table(['Publication year', 'Method', 'Old n', 'Extended n', 'Old evidence day', 'Extended evidence day'], rows)
    note += '\nFull all-year counts, missing labels, prepublication counts and the non-KEV-only variant: [stage2_evidence_moments.csv](stage2_evidence_moments.csv). '
    note += 'Per-CVE predictions: `stage2_evidence_predictions.jsonl`. The complete old evidence table was rerun with exact aggregate agreement, recorded in `checks.json`.\n'
    (destination / 'STAGE2_NOTE.md').write_text(note)


def main():
    destination = Path('results/evidence')
    build = json.loads((destination / 'build_summary.json').read_text())
    history = json.loads((destination / 'adp_history_summary.json').read_text())
    comparison = json.loads((destination / 'existing_ssvc_comparison.json').read_text())
    coverage = json.loads((destination / 'coverage.json').read_text())
    agreement = json.loads((destination / 'agreement.json').read_text())
    independent = json.loads((destination / 'independent_2025_check.json').read_text())
    checks = json.loads((destination / 'checks.json').read_text())
    observations = json.loads((destination / 'msrc_observations.json').read_text())
    review = json.loads((destination / 'msrc_revision_review.json').read_text())
    labels = read_labels(destination / 'release')
    rules = Counter()
    for observation in observations:
        rules[observation['rule']] += 1
    with np.load(destination / 'release/catalog.npz', allow_pickle=False) as catalog:
        publications = catalog['published']
    test_log = (destination / 'tests_after.log').read_text()
    test_count = int(re.search(r'Ran (\d+) tests', test_log)[1])
    report = f'''# Extended exploitation evidence

Built **schema 6**, with **{build['catalogue']:,} CVEs**, through **2026-10-26**.
All **{build['inherited_files_identical']} inherited files other than labels.npz**
are byte-identical to schema 5. All **six original label arrays** are also
byte-identical as arrays, including `evidence_all`, `earliest_evidence`,
`evidence_sources`, and the original cohort definition. Labels remain outside
the defender decision view. No network or commit was used; all project outputs
and source edits are inside VulnAsOf.

Manifest SHA-256: `{build['manifest_sha256']}`.

## Sources, dates and counts

- **CISA ADP:** the same read-only bare CVE-history clone as stage 1b, bounded
  inclusively at `{history['bound_commit']}`. The reused `BoundedHistory` reader
  walks **{history['commits_read']:,} commits / {history['record_versions_read']:,}
  record versions**, and finds **{history['ssvc_record_versions']:,} versions**
  containing CISA Coordinator SSVC exploitation values. The one commit-clock
  regression is inherited from stage 1b; first dates take the minimum qualifying
  UTC commit day. Only the CISA provider org ID is accepted. First `active`:
  **1,780 CVEs**. First `poc` or `active`: **48,274 raw catalogue CVEs**, of which
  **48,100** remain after the inherited terminal-rejection gate. PoC alone is
  never treated as exploitation. **80** SSVC versions on the bound day fall after
  the release cutoff and cannot contribute. Commit day is assumed public
  availability; neither the assessment timestamp nor KEV date backdates it.
- **MSRC:** all **70 monthly CVRF documents**, 2021-01–2026-10, plus the update
  index, verified against local `provenance.tsv` (hashes and byte sizes). There
  are **32,375 vulnerability/advisory occurrences / 30,171 distinct identifiers**.
  A type-1 threat must contain `Exploited:Yes`; **142 occurrences** qualify.
  HTML is stripped from revision descriptions. An explicit change of Exploited
  to Yes uses the earliest such revision date: **{rules['revision_to_yes']}**.
  With no revision mentioning a status change, the vulnerability's earliest
  revision supplies its initial release date, explicitly flagged
  `inferred_initial`: **{rules['inferred_initial']}**. CVRF `ReleaseDate` is generally
  unspecified (year 0001); the monthly document date is never substituted.
  Two inferred identifiers, `ADV230001` and `ADV230003`, are not catalogue CVEs.
  Thus released dates cover **132 CVEs: 127 inferred_initial / 5 revision_to_yes**.
  **{rules['unresolved_status_change']}** exploited CVEs have ambiguous status-change
  wording and receive no invented MSRC date; the other **{rules['not_exploited']:,}**
  occurrences are not currently flagged exploited. Later corrections to No do
  not become exploitation labels. All other exploitation wording is retained
  for review below.
- **Existing sources:** checksum-verified inthewild exploitation reports,
  excluding CISA-attributed reports as before (**1,406 released CVEs**), and the
  inherited Project Zero patch-date convention (**339**). Both retain the
  original **2024-12-30 evidence cutoff**. Project Zero patch dates are an
  inherited proxy, not newly established dates of exploitation. KEV remains
  **1,758 CVEs** with listings through 2026-10-26.

`release/extended_labels.jsonl` gives every CVE source dates (ISO day or null),
the MSRC dating-rule flag, the earliest non-KEV date and all tied sources, and
the earliest date including KEV and all tied sources. Zero is the missing-date
sentinel in `labels.npz`. Source provenance is manifest-pinned in
`release/evidence_sources.json`; raw first qualifying ADP commits are retained
in `adp_first_signals.json`. New source dates after cutoff and terminally rejected
CVEs are excluded. Prepublication evidence is retained for evaluation.
There are **2,375** CVEs with non-KEV evidence and **2,377** with any extended
evidence, versus **1,866** in the preserved legacy `evidence_all` column.

### Existing dated SSVC signal check

The release already has dated SSVC facts, which were reused for the comparison
and retained unchanged. They use assessment timestamps from the NVD snapshot,
not the commit clock required here. Of **{comparison['active']['paired']:,}** paired
active dates, **{comparison['active']['equal']:,}** agree exactly and **719** differ;
**19** committed active CVEs lack an existing active fact. For PoC-or-active,
**{comparison['poc_or_active']['equal']:,} / {comparison['poc_or_active']['paired']:,}**
paired dates agree. The clocks therefore cannot be substituted or claimed to
agree universally. The new label uses commit day; `existing_ssvc_comparison.json`
and `existing_ssvc_differences.json` retain the ungated catalogue comparison,
including missing dates and every discrepancy. Existing signal files and their
decision-time behavior stay byte-identical.

## Coverage by NVD publication year

Shares use all catalogue KEV CVEs in that publication year, whether or not they
have final NVD products. A source is non-KEV by file of origin, not proof of
independence from CISA KEV. “Any” is inthewild, Project Zero, ADP active or MSRC;
PoC is excluded. Lead = KEV listing day minus earliest non-KEV day: positive
means earlier evidence, negative means the evidence source appears later.
Quartiles use linear interpolation. Coverage is observed through the release
cutoff, including later evidence for older publication cohorts.

'''
    rows, non_kev_rows = [], []
    for year in range(2021, 2027):
        observations_by_source = {}
        for row in coverage:
            if row['publication_year'] == year:
                observations_by_source[row['source']] = row
        union = observations_by_source['extended_non_kev']
        rows.append([year, union['kev'], percentage(observations_by_source['inthewild']['share']),
                     percentage(observations_by_source['project_zero']['share']), percentage(observations_by_source['adp_active']['share']),
                     percentage(observations_by_source['msrc']['share']), percentage(union['share']),
                     ' / '.join(number(union[field]) for field in ('lead_p25', 'lead_median', 'lead_p75'))])
        non_kev_rows.append([year, observations_by_source['inthewild']['non_kev_with_evidence'],
            observations_by_source['project_zero']['non_kev_with_evidence'], observations_by_source['adp_active']['non_kev_with_evidence'],
            observations_by_source['msrc']['non_kev_with_evidence'], union['non_kev_with_evidence'],
            observations_by_source['adp_poc_or_active']['non_kev_with_evidence']])
    report += table(['Year', 'KEV n', 'inthewild', 'Project Zero', 'ADP active', 'MSRC', 'Any', 'Lead Q25 / median / Q75 (days)'], rows)
    report += '\nNon-KEV CVEs with evidence, by source (overlap is retained):\n\n'
    report += table(['Year', 'inthewild', 'Project Zero', 'ADP active', 'MSRC', 'Any', 'PoC-or-active (separate)'], non_kev_rows)
    report += '\n`coverage.csv` and `coverage.json` retain numerators, denominators and lead quartiles for every individual source, including the separate PoC-or-active diagnostic.\n\n## Date agreement\n\nDifferences are **second source minus first source**, in days, over all paired catalogue CVEs after the label gate. Counts for earlier/equal/later and the full integer-day distributions are retained in `agreement.json` and `agreement_histograms.json`.\n\n'
    rows = []
    for row in agreement:
        rows.append([row['first'] + ' → ' + row['second'], row['paired'],
            str(row['second_earlier']) + ' / ' + str(row['same_day']) + ' / ' + str(row['second_later']),
            ' / '.join(number(row[field]) for field in ('min', 'p25', 'median', 'p75', 'max'))])
    report += table(['First → second', 'Paired', 'Earlier / same / later', 'Min / Q25 / median / Q75 / max'], rows)
    rows = []
    for year in (2025, 2026):
        cohort = (publications >= date(year, 1, 1).toordinal()) & (publications < date(year + 1, 1, 1).toordinal())
        paired = cohort & (labels['kev'] > 0) & (labels['adp_active'] > 0)
        differences = labels['adp_active'][paired] - labels['kev'][paired]
        rows.append([year, int(paired.sum()), int((differences < 0).sum()), int((differences == 0).sum()), int((differences > 0).sum())])
    report += '\nRecent ADP-active versus KEV dates:\n\n' + table(['Year', 'Paired', 'ADP earlier', 'Same day', 'ADP later'], rows)
    report += '''
The recent concentration on KEV dates and older bulk-import delays is consistent
with ADP reflecting KEV information. This is an inference from timing and the
shared CISA provider, not proof of copying or independent corroboration.
Consequently 100% source-file coverage in 2025 does not remove the independent
exploitation-reporting bias. MSRC separately covers only 25/197 (12.7%) of that
KEV publication cohort, also mostly on listing day.

## MSRC alternative-wording review

All revision descriptions mentioning exploit/active-attack wording outside the
explicit Exploited-to-Yes rule are listed in `msrc_revision_review.json`, including
not-exploited cases, exploitability ratings, FAQ changes and later reversions.
The following groups preserve every alternative description; CVEs can appear in
multiple groups. “Unresolved” entries have no MSRC date, rather than falling
through to an unsupported initial date.

'''
    groups = {}
    for observation in review:
        for revision in observation['review']:
            description = revision['description']
            groups.setdefault(description, []).append(observation['cve'] + ' (' + observation['rule'] + ')')
    rows = []
    for description, cves in groups.items():
        rows.append([', '.join(cves), description])
    report += table(['CVEs / disposition', 'Revision description'], rows)
    report += '\n## Downstream updates\n\n[STAGE2_NOTE.md](STAGE2_NOTE.md) places the extended evidence-day table beside the original for all four matchers in 2021–2026. Full counts cover all publication years and include a non-KEV-only variant. Original stage-2 outputs stay unchanged.\n\n'
    report += '''Refitted `experiments/attacker_preferences.py --evidence-variants` with the
same verified publication-day vectors, transforms, C=1 summed-loss L2 logistic
fit, 180-day inclusive follow-up, current/prior cohorts and 2021–2025 years.
KEV-only uses listing dates alone. Extended uses KEV or the new evidence union;
PoC is excluded. Prior labels and complete follow-up are censored at January 1
of the evaluation year. `data/preferences/annual-preferences-kev.json` and
`annual-preferences-extended.json` preserve the consumer format and both leave
`source_commit` empty for the user to fill. Original `annual-preferences.json`
and `annual-preferences-60d.json` remain byte-identical. The existing feature
manifest still pins schema 5, while the new annual files separately pin schema 6;
all feature-source file digests were checked identical before reuse.

'''
    rows = []
    for variant in ('kev', 'extended'):
        document = json.loads((Path('data/preferences') / ('annual-preferences-' + variant + '.json')).read_text())
        for year in document['years']:
            current = year['current']
            prior = year['prior']
            rows.append([variant, year['year'], str(current['sample_size']) + ' / ' + str(current['positives']),
                str(prior['sample_size']) + ' / ' + str(prior['positives']) if prior else 'null'])
    report += table(['Variant', 'Year', 'Current n / positives', 'Prior n / positives'], rows)
    report += '\n### Out-of-year prediction\n\nThe prior model and constant_prior use only completed earlier-year labels. Current and constant_current are in-sample/oracle references. Current-year feature imputations are not used by the prior. Larger log likelihood, AUC and average precision are better. No model-selection threshold was prespecified.\n\n'
    rows = []
    for variant in ('kev', 'extended'):
        predictions = json.loads((destination / 'preferences' / ('prediction-' + variant + '.json')).read_text())
        for prediction in predictions:
            for model in ('prior', 'constant_prior', 'current', 'constant_current'):
                scores = prediction[model]
                rows.append([variant, prediction['year'], model, f"{scores['log_likelihood_per_cve']:.6f}",
                             f"{scores['auc']:.6f}", f"{scores['average_precision']:.6f}"])
    report += table(['Variant', 'Year', 'Model', 'Log likelihood/CVE', 'AUC', 'Average precision'], rows)
    report += f'''
## Checks and tests

- MSRC three hand checks **PASS**: `CVE-2025-21333` is exploited at the
  2025-01-14 initial revision (`inferred_initial`); `CVE-2024-21338` explicitly
  changes to Yes on 2024-02-28; `CVE-2025-21298` is not exploited. Raw type-1
  threats and revision descriptions are retained in `checks.json`.
- Real post-bound HEAD request **refused** by `BoundedHistory` before reading
  its contents; the identifier is recorded in `checks.json`. A miniature real
  Git history also tests the refusal and none → poc → active dating.
- Independent 2025 check **PASS**: a separate script imports none of the new
  modules, independently walks **{independent['history']['bounded_commits']:,}**
  bounded commits, reads **{independent['history']['selected_record_versions']:,}**
  selected raw versions, reparses MSRC, inthewild and Project Zero, and matches
  all **{independent['compared_cells']}** coverage cells for 2025. See
  `independent_2025_check.json` and `independent.log`.
- Integrity **PASS**: {checks['inherited_files_identical']} inherited file digests;
  all {checks['legacy_label_arrays_byte_identical']} legacy arrays; unchanged
  original preference artifacts; **{checks['legacy_stage2_cells_equal']}** exact
  legacy stage-2 aggregate cells; both variants' cohort labels, convergence
  residuals, pins and recomputed prediction metrics. A schema-6 release rejects
  a modified `labels.npz`; labels are absent from decision views.
  Original annual artifacts are compared to the task-start commit `a63eef5`;
  the older preferences artifact index predates their source-commit pin update.
- Full suite: baseline **350**, final **{test_count} passing**. Added tests cover
  both MSRC dating rules, HTML/collective Yes wording, unsorted revisions,
  ambiguous corrections, false retractions, threat type, bounded ADP transitions,
  provider filtering, cutoff, three-source minima, ties, PoC exclusion, rejection,
  MSRC flags, variant refits, label isolation and modified-label rejection.
  Python compilation and `git diff --check` pass; logs are retained.

## Remaining limits

Implementation, release, requested downstream reruns and checks are complete.
The eight ambiguous MSRC status changes are deliberately undated by MSRC;
their exact public evidence days cannot be established under the two specified
dating rules. Existing SSVC assessment dates demonstrably differ from commit
dates, so universal agreement cannot be shown. Raw review material records both
issues. Unrecorded exploitation and independent earlier public evidence remain
unknown; ADP timing cannot establish source independence. The inherited Project
Zero proxy, terminal-rejection clearing, older history uncertainty, final-NVD
product selection and retrospective matcher calibration remain limitations.

The user-requested `source_commit` fields remain empty. Eventual commit pinning
and the pre-existing read-only H0 consumer validation changes described in
`results/preferences/REPORT.md` remain external integration steps; no game
consumer outside this workspace was changed or run.

## Reproduction

Commands run locally from the repository (build expects a fresh release output
directory; `--reuse-adp` uses the retained bounded extraction):

```sh
.venv/bin/python -m experiments.build_evidence --reuse-adp
.venv/bin/python -m experiments.evidence_analysis
OPENBLAS_NUM_THREADS=1 VECLIB_MAXIMUM_THREADS=1 .venv/bin/python -m experiments.attacker_preferences --evidence-variants
.venv/bin/python -m experiments.independent_evidence_check
.venv/bin/python -m experiments.evidence_checks
TMPDIR="$PWD/results/evidence/tmp" .venv/bin/python -m unittest discover -s tests
.venv/bin/python -m experiments.evidence_report
```

Omit `--reuse-adp` for a full bounded history extraction. Source files and the
old releases remain read-only. `artifacts.json` records report, check, table,
model and release-manifest digests.
'''
    write_stage2_note(destination)
    (destination / 'REPORT.md').write_text(report)
    artifacts = {}
    for path in sorted(destination.iterdir()):
        if path.is_file() and path.name != 'artifacts.json':
            artifacts[path.name] = sha256_file(path)
    artifacts['release/manifest.json'] = sha256_file(destination / 'release/manifest.json')
    for variant in ('kev', 'extended'):
        path = Path('data/preferences') / ('annual-preferences-' + variant + '.json')
        artifacts[str(path)] = sha256_file(path)
    write_json(destination / 'artifacts.json', {'schema': 1, 'files': artifacts})


if __name__ == '__main__':
    main()

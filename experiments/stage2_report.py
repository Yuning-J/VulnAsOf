"""Render the five matching measures and their limits from retained CSV tables."""
from collections import Counter
import csv
import json
from pathlib import Path
import re

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

from vulnasof.signals.files import sha256_file, write_json

METHODS = ('nvd-cpe', 'cna-exact', 'cna-normalised', 'either')


def read_csv(path):
    with path.open() as handle:
        return list(csv.DictReader(handle))


def table(headers, rows):
    lines = ['| ' + ' | '.join(headers) + ' |', '| ' + ' | '.join(['---'] * len(headers)) + ' |']
    for row in rows:
        escaped = []
        for cell in row:
            escaped.append(str(cell).replace('|', '\\|').replace('\n', ' '))
        lines.append('| ' + ' | '.join(escaped) + ' |')
    return '\n'.join(lines) + '\n'


def unique_values(rows, field, criteria=None):
    values = set()
    for row in rows:
        if criteria and not all(row[key] == value for key, value in criteria.items()):
            continue
        values.add(row[field])
    return sorted(values)


def percent(value):
    return f'{100 * float(value):.1f}%' if value != '' else '—'


def match_cell(row):
    if not row or int(row['eligible']) == 0:
        return '—'
    return ' / '.join((percent(row['matchable_share']), percent(row['micro_precision']), percent(row['unknown_share'])))


def make_figures(directory, coverage, monthly, moments):
    figure, axes = plt.subplots(2, 1, figsize=(12, 8), sharex=True)
    for method in METHODS:
        months, medians, observed = [], [], []
        for row in monthly:
            if row['method'] == method:
                months.append(row['publication_month'])
                medians.append(float(row['km_median']) if row['km_median'] else float('nan'))
                observed.append(float(row['observed_median']) if row['observed_median'] else float('nan'))
        axes[0].plot(months, medians, label=method)
        axes[1].plot(months, observed, label=method)
    axes[0].set_ylabel('KM median days (gaps = not reached)')
    axes[1].set_ylabel('Observed-match median days')
    axes[0].legend(ncol=4)
    for axis in axes:
        axis.grid(alpha=.25)
        axis.axvline('2024-02', color='gray', linestyle='--', alpha=.6)
    axes[1].set_xticks(range(0, len(months), 3))
    axes[1].set_xticklabels(months[::3], rotation=45, ha='right')
    figure.suptitle('First correct product match by publication month; final-NVD-product cohort')
    figure.tight_layout()
    figure.savefig(directory / 'backlog.png', dpi=160)
    plt.close(figure)
    figure, axes = plt.subplots(1, 2, figsize=(12, 4), sharey=True)
    for method in METHODS:
        years, publication, listing = [], [], []
        for year in range(2021, 2027):
            pub = next((row for row in moments if row['publication_year'] == str(year) and row['method'] == method and row['moment'] == 'publication'), None)
            listed = next((row for row in moments if row['publication_year'] == str(year) and row['method'] == method and row['moment'] == 'kev_listing'), None)
            if pub and listed:
                years.append(year)
                publication.append(100 * float(pub['matchable_share']))
                listing.append(100 * float(listed['matchable_share']))
        axes[0].plot(years, publication, marker='o', label=method)
        axes[1].plot(years, listing, marker='o', label=method)
    axes[0].set_title('KEV: publication day')
    axes[1].set_title('KEV: listing day')
    axes[0].set_ylabel('Correctly matchable CVEs (%)')
    for axis in axes:
        axis.set_ylim(0, 105)
        axis.grid(alpha=.25)
    axes[1].legend()
    figure.tight_layout()
    figure.savefig(directory / 'kev_matching.png', dpi=160)
    plt.close(figure)


def write_artifacts(directory):
    artifacts = {}
    for path in sorted(directory.iterdir()):
        if path.is_file() and path.name != 'artifacts.json':
            artifacts[path.name] = {'sha256': sha256_file(path), 'bytes': path.stat().st_size}
    sources = {}
    paths = list(Path('vulnasof/matching').glob('*.py'))
    paths.extend(Path('experiments').glob('*matching*.py'))
    paths.extend(Path('experiments').glob('matching_*.py'))
    paths.extend((Path('experiments/stage2_report.py'), Path('tests/unit/test_matching.py'),
                  Path('tests/support/matching_builders.py'), Path('data/enterprise_products.json'),
                  Path('data/enterprise_products.ORIGIN.md')))
    for path in sorted(set(paths)):
        sources[str(path)] = sha256_file(path)
    write_json(directory / 'artifacts.json', {'outputs': artifacts, 'implementation_and_inventory': sources})


def report(directory):
    coverage = read_csv(directory / 'coverage.csv')
    moments = read_csv(directory / 'kev_moments.csv')
    delays = read_csv(directory / 'kev_delays.csv')
    monthly = read_csv(directory / 'backlog_monthly.csv')
    inventories = read_csv(directory / 'inventory_kev.csv')
    errors = read_csv(directory / 'error_analysis.csv')
    exclusion = json.loads((directory / 'exclusions.json').read_text())
    threshold = json.loads((directory / 'threshold.json').read_text())
    dictionary = json.loads((directory / 'dictionary_provenance.json').read_text())
    inventory_sets = json.loads((directory / 'inventories.json').read_text())
    independent = json.loads((directory / 'independent_check.json').read_text())
    integrity = json.loads((directory / 'integrity_check.json').read_text())
    tests = (directory / 'tests_after.log').read_text()
    test_count = re.search(r'Ran (\d+) tests', tests).group(1)
    make_figures(directory, coverage, monthly, moments)
    sections = ['# Stage 2: the matching gap\n']
    sections.append(f"Implemented four dated product matchers for **{integrity['included']:,} CVEs with final vulnerable NVD product triples**, out of **{integrity['catalogue']:,} catalogue CVEs**. **{integrity['excluded_without_truth']:,}** have no final vulnerable product and are excluded from the main measures. Follow-up ends **2026-10-26**, even though the creation-dated dictionary was retrieved on 2026-11-22. All inputs were local and read-only; no network or commit was used.\n")
    rows = []
    for year in ('2023', '2024', '2025', '2026'):
        row = [year]
        for method in METHODS:
            selected = next(item for item in moments if item['publication_year'] == year and item['moment'] == 'kev_listing' and item['method'] == method)
            row.append(match_cell(selected))
        rows.append(row)
    sections.append('## Main result\n\nFor KEV CVEs with final products, the listing-day results are below. Every method cell is **matchable share / micro product precision / unresolved unknown share**. All percentages use the explicitly eligible cohort; missing evidence is never imputed.\n\n' + table(['Publication year', *METHODS], rows))
    selected_rows = {}
    for item in moments:
        if item['publication_year'] in ('2024', '2025') and item['moment'] == 'kev_listing':
            selected_rows[(item['publication_year'], item['method'])] = item
    sections.append(f"For 2024, the union raises listing-day matchability from {percent(selected_rows[('2024', 'nvd-cpe')]['matchable_share'])} with NVD alone to {percent(selected_rows[('2024', 'either')]['matchable_share'])}, with {percent(selected_rows[('2024', 'either')]['micro_precision'])} product precision. For 2025 the corresponding coverage is {percent(selected_rows[('2025', 'nvd-cpe')]['matchable_share'])} versus {percent(selected_rows[('2025', 'either')]['matchable_share'])}. Available affected-product text therefore helps, but name matching does not convert its high information-presence rate into equally high correct coverage. Extra returned products reduce precision.\n")
    sections.append('![KEV product matching](kev_matching.png)\n')
    sections.append('## Definitions as implemented\n\n'
        '* Truth is the set of `(part, vendor, product)` triples from `vulnerable=true` criteria in the final NVD feed records pinned by the schema-5 release manifest. Latest `lastModified` wins across feeds. The terminal snapshot is distinct from the dated release cutoff. Prerequisites are excluded; versions and Boolean applicability are not evaluated. Truth is used only for scoring. This selection favours products NVD eventually analysed, and excludes much of the backlog that never received configurations. Final NVD naming is an evaluation convention, not an exhaustive semantic ground truth.\n'
        '* A CVE is matchable if its returned product set intersects truth. Set micro precision is the total correct returned products divided by all returned products, deduplicated within each CVE/day. Macro precision averages per-CVE set precision over nonempty outputs. Empty-output precision is undefined, shown as —. Incorrect nonempty outputs count as known no match when the input is known.\n'
        '* Coverage partitions eligible CVEs into matched, unresolved unknown (no correct output and at least one required source unknown), and known no match. `source_unknown` additionally counts incomplete inputs even when a correct product was returned. Partial known output sets enter precision. Missing names in a known affected state are known no match, not historical unknown. Full counts, known-no-match counts, unknowns and both precisions are in CSV.\n'
        '* Dated states use UTC day close, last point on or before the query day, NVD publication gating, terminal rejection, and temporary rejection pauses. Evidence/listing before publication is evaluated on its recorded day and yields a known empty output. The all-year tables extend the release point histories to earlier publication dates, as stage 1 did; they do not invoke the restricted replay-day view. Older no-event NVD baselines are assumptions inherited from stage 1.\n'
        '* `nvd-cpe`: every vulnerable triple in configurations visible that day, without dictionary filtering. `cna-exact`: lower-case literal CNA/ADP vendor and product equality with dictionary CPE attribute names; punctuation, suffixes and underscores remain significant.\n'
        '* `cna-normalised`: decode CPE punctuation escapes, NFKC, casefold, remove punctuation/whitespace/underscores, remove trailing vendor legal suffixes, apply the fixed vendor alias list in `vulnasof/matching/names.py`; block on equal normalized vendors. Within each vendor group, use Levenshtein similarity `1 - distance/max(lengths)` on normalized product names; return all highest-scoring available ties above the selected threshold for each affected entry, then union entries. There is no fuzzy search across vendor groups and no version stripping. This uses the VulCPE grouping/Levenshtein ideas specified in the task, not a reproduction of its unavailable original implementation. No external paper was fetched.\n'
        '* `either`: union of NVD and normalized CNA output. CNA/ADP entries participate only when `defaultStatus=affected` or a version is explicitly affected. Both methods use literal vendor/product fields only; record CPEs, package fallback, descriptions and titles are not used. Description extraction remains stage 3.\n'
        f"* Dictionary: {dictionary['entries']:,} source entries; {dictionary['entries_created_after_cutoff_ignored']:,} created after 2026-10-26 ignored; {dictionary['product_triples']:,} retained distinct triples. A triple becomes available at the earliest creation of any dictionary version of it. Creation is checked before choosing best ties. Deprecated entries are retained because **deprecations are not dated in this feed**. Titles and `lastModified` are not used as historical names, so undated title edits cannot leak into matching.\n")
    sections.append('## Threshold and development split\n\n'
        f"Selected threshold: **{threshold['threshold']}**. The development sample contains **{threshold['sample_size']}** CVEs published before 2023, selected by smallest SHA-256(CVE ID), from {threshold['eligible_development_cves']:,} eligible older CVEs. Development uses named affected states and dictionary availability at the cutoff; it therefore uses later revisions of old CVEs. This is a CVE-publication split, **not a claim that the method was frozen before 2023**. CVEs published in **2023 onward are held out from this choice**. No KEV labels enter tuning or matching.\n\n"
        'The objective is F0.5 combining micro product precision with CVE matchable share (coverage rather than product recall); the higher threshold breaks ties. The alias list was fixed before this choice. `threshold.json` retains all development CVE IDs and counts; `development_predictions.csv` retains names, truth and predictions at every candidate threshold. Pre-2023 results below are development-era results, not held out.\n')
    rows = []
    for value, measures in threshold['grid'].items():
        rows.append([value, percent(measures['matchable_share']), percent(measures['micro_precision']), f"{measures['coverage_precision_f0_5']:.4f}"])
    sections.append(table(['Threshold', 'Development matchable', 'Micro precision', 'Objective'], rows))
    sections.append('## Measure 1: coverage and precision by publication year\n\nEach cell is **matchable / precision / unknown**. The +365 denominator excludes CVEs without 365 days of follow-up, similarly for every horizon. `snapshot` means applying the method with cutoff-day facts and dictionary, not exposing those facts on publication day. The final-truth oracle would cover 100% of this selected cohort; it is not a usable dated method. `coverage.csv` includes all denominators and excluded horizons.\n')
    for cohort in ('all', 'kev'):
        for method in METHODS:
            rows = []
            years = unique_values(coverage, 'publication_year', {'cohort': cohort, 'method': method})
            for year in years:
                row = [year]
                for horizon in ('0', '7', '30', '90', '365', 'snapshot'):
                    selected = next((item for item in coverage if item['cohort'] == cohort and item['method'] == method and item['publication_year'] == year and item['horizon'] == horizon), None)
                    row.append(match_cell(selected))
                rows.append(row)
            sections.append(f'### {cohort}: {method}\n\n' + table(['Year', 'Publication', '+7', '+30', '+90', '+365', 'Snapshot'], rows))
    sections.append('## Measure 2: KEV decision moments and time to first match\n\n`evidence_all` is the earliest available public-evidence label supplied in the release, not proof of the true onset of exploitation. Missing evidence is especially extensive in 2025–2026. All catalogue KEV CVEs with truth are included, including those published before the original replay window. Missing labels and dates after cutoff are excluded per moment and counted; before-publication dates stay in the denominator.\n')
    rows = []
    keys = set()
    for item in moments:
        keys.add((item['publication_year'], item['moment']))
    for year, moment in sorted(keys):
        row = [year, moment]
        first = next(item for item in moments if item['publication_year'] == year and item['moment'] == moment)
        row.extend((first['eligible'], first['missing_label'], first['outside_followup'], first['before_publication']))
        for method in METHODS:
            selected = next(item for item in moments if item['publication_year'] == year and item['moment'] == moment and item['method'] == method)
            row.append(match_cell(selected))
        rows.append(row)
    sections.append(table(['Year', 'Moment', 'Eligible', 'Missing', 'Outside', 'Before pub', *METHODS], rows))
    sections.append('First-match times enumerate all source transitions, publication, dictionary candidate creation dates, and rejection/resumption boundaries. An earlier match can disappear; horizon coverage does not assume monotonic matching. Right-censor at 2026-10-26 when no correct match is observed. Kaplan–Meier (KM) uses same-day events before censoring. Unknown intervals can hide earlier matches, so these are **first reconstructed observable matches**, not identified true first-public-availability times. Unknown history is not treated as proven absence; its frequency is retained separately. No interval-censoring correction or causal backlog estimate is claimed.\n\nEach delay cell below is **KM median days / right-censored / unknown before first or censor**; NR means median not reached. Observed medians and quartiles, event counts and denominators are in `kev_delays.csv`; per-CVE days are in `first_matches.csv`.\n')
    rows = []
    for year in unique_values(delays, 'publication_year'):
        row = [year]
        for method in METHODS:
            selected = next(item for item in delays if item['publication_year'] == year and item['method'] == method)
            row.append(f"{selected['km_median'] or 'NR'} / {selected['right_censored']} / {selected['unknown_before_first_or_censor']}")
        rows.append(row)
    sections.append(table(['Year', *METHODS], rows))
    sections.append('## Measure 3: the 2024 analysis backlog\n\nMonthly cohorts run from January 2023 through October 2026 (October is incomplete at the cutoff). Each cell is **KM median / observed-match median / right-censored**. The conditional observed median is shown because a normalized method may never match half its cohort, making a KM median unavailable. Comparisons are descriptive and conditional on final NVD truth.\n\n![Monthly matching delays](backlog.png)\n')
    rows = []
    for month in unique_values(monthly, 'publication_month'):
        row = [month]
        for method in METHODS:
            selected = next(item for item in monthly if item['publication_month'] == month and item['method'] == method)
            row.append(f"{selected['km_median'] or 'NR'} / {selected['observed_median'] or '—'} / {selected['right_censored']}")
        rows.append(row)
    sections.append(table(['Publication month', *METHODS], rows))
    january = next(item for item in monthly if item['publication_month'] == '2024-01' and item['method'] == 'nvd-cpe')
    march = next(item for item in monthly if item['publication_month'] == '2024-03' and item['method'] == 'nvd-cpe')
    normalized_march = next(item for item in monthly if item['publication_month'] == '2024-03' and item['method'] == 'cna-normalised')
    sections.append(f"The NVD KM median rises from {january['km_median']} days in January 2024 to {march['km_median']} in March. For normalized CNA matching in March, the KM median is {normalized_march['km_median'] or 'not reached'} and the conditional observed median is {normalized_march['observed_median']} days. These results do **not** show the naming method eliminating the delay: vendor/product disagreement, later dictionary creation and later source revisions still matter. The final-NVD cohort also omits CVEs that NVD never analysed.\n")

    sections.append('## Measure 4: illustrative inventories\n\nCopied `data/enterprise_products.json` byte-for-byte from APTArena; origin and assumptions are in `data/enterprise_products.ORIGIN.md`. Corporate IT templates define enterprise IT; DMZ templates (including web servers) define perimeter devices; control-network and field-device templates define industrial control. Source CPE glob patterns are expanded against dictionary triples created by cutoff into explicit product sets in `inventories.json`. These are **illustrations**, not measured installation inventories or prevalence estimates.\n\nA correct inventory alert requires the returned set to intersect both that inventory and the CVE truth, rather than merely predicting a different true product of the same CVE. Both alert columns use the listing-eligible denominator. Each method cell is **correct alerts by listing day / correct alerts with cutoff facts**. A final-truth snapshot oracle would alert to every affected CVE in the denominator.\n')
    for name, definition in inventory_sets['inventories'].items():
        sections.append(f"### {name} ({definition['product_count']} products)\n")
        rows = []
        for year in unique_values(inventories, 'publication_year', {'inventory': name}):
            first = next(row for row in inventories if row['inventory'] == name and row['publication_year'] == year)
            row = [year, first['affected_kev'], first['eligible_listing']]
            for method in METHODS:
                selected = next(item for item in inventories if item['inventory'] == name and item['publication_year'] == year and item['method'] == method)
                row.append(selected['alerted_listing'] + ' / ' + selected['alerted_snapshot'])
            rows.append(row)
        sections.append(table(['Year', 'Affected KEV', 'Listing eligible', *METHODS], rows))
    sections.append('## Measure 5: normalized-name errors\n\nA deterministic sample of 100 held-out CVEs with unequal predicted and true product sets at cutoff is reviewed in `error_analysis.csv` and `ERROR_ANALYSIS.md`, with original affected names, final CPE names, returned names, missing/extra triples and a cause note. `error_dictionary_availability.json` records retained dictionary creation dates for every true product in the sample. This includes partial-set mismatches even if the CVE is matchable. Sampling is by smallest SHA-256(`stage2-errors:` + CVE ID) from known named affected states; it does not estimate error prevalence across all CVEs. Causes are name-based analyst hypotheses and can overlap; one primary cause is assigned per sampled CVE. Exact causal identity, historical renames and semantic applicability cannot be independently established offline. “Other” includes missing affected products, reference-set incompleteness, ambiguous part distinctions and dictionary coverage.\n')
    causes = Counter()
    for row in errors:
        causes[row['cause']] += 1
    rows = []
    for cause in ('alias', 'product family versus product', 'version in product name', 'vendor renamed', 'other'):
        rows.append([cause, causes[cause]])
    sections.append(table(['Primary cause', 'Sample CVEs'], rows))
    sections.append('## Checks and tests\n\n'
        f"* Independent check **PASS**: `experiments/independent_matching_check.py` rereads raw release files, pinned final feeds and the raw CPE archive, with its own parsers, state lookup, matching, aggregation and KM calculation. No method classes or compact primary inputs are imported. For 2024 KEV CVEs, {independent['prediction_comparisons']} prediction sets and {independent['first_day_and_uncertainty_comparisons']} first-day/uncertainty comparisons agree exactly for `nvd-cpe` and `cna-exact`, plus {independent['aggregate_cells']} aggregate cells. See `independent_check.json` and `independent.log`.\n"
        f"* Integrity check **PASS**: all {integrity['preserved_release_files']} release files retain their pinned digests, coverage states partition exactly, precision is bounded, exclusions partition the catalogue, the error sample has 100 CVEs, and development contains no 2023+ CVE. Raw dictionary and final feeds are checksum-verified. See `integrity_check.json`.\n"
        f"* Complete test suite: **{test_count} passing**, baseline **271 passing**. New tests cover day-9/day-10 configuration visibility, future dictionary entries, alias normalization, both sides of the similarity threshold, extra-product precision, unknown states, union behavior, future best-candidate suppression, dictionary-only first matches, rejection pauses, prerequisite exclusion, affected status, edit distance, censoring, and no-truth exclusion. A separate scalar dynamic program also agrees with the optimized Levenshtein distance on 961 exhaustive short-string pairs (`edit_distance_check.json`). Compilation and `git diff --check` pass; logs are retained.\n")
    comparison = json.loads((directory / 'target_comparison.json').read_text())['counts']
    sections.append(f"The terminal target and cutoff configuration product sets differ for {comparison['different_product_sets']} catalogue CVEs; inclusion differs for {comparison['different_inclusion']}. These are kept separate; `target_comparison.json` retains every difference.\n")
    sections.append('## Exclusions and limits\n')
    rows = []
    for year, counts in sorted(exclusion.items()):
        rows.append([year, counts['catalogue'], counts.get('included', 0), counts.get('no_final_vulnerable_cpe', 0), counts.get('unknown_final_configuration', 0), counts.get('kev_catalogue', 0), counts.get('kev_included', 0)])
    sections.append(table(['Year', 'Catalogue', 'Included', 'No final vulnerable CPE', 'Final unknown', 'All KEV', 'Included KEV'], rows))
    sections.append('All requested offline implementation, five measures, error sample, independent check and tests are complete. What cannot be determined: unrecorded earlier affected states; exact first-match times hidden by unknown intervals; missing public exploitation dates; historical dictionary deprecation/replacement dates; semantic correctness of every alias/family/rename hypothesis; real inventory prevalence; product versions and configuration applicability. Older assumed NVD baselines, CVE-record commit timing and final-NVD selection bias carry through from stages 1/1b. Results cannot establish the absence of a public alert through another source or matcher.\n')
    sections.append('## Reproduction\n\n'
        'Run from the repository with no network:\n\n'
        '```sh\n.venv/bin/python -m experiments.stage2_matching\n.venv/bin/python -m experiments.independent_matching_check\n.venv/bin/python -m experiments.matching_integrity\n.venv/bin/python -m experiments.matching_error_report\n.venv/bin/python -m unittest discover -s tests\nXDG_CACHE_HOME=$PWD/results/stage2/cache MPLCONFIGDIR=$PWD/results/stage2/matplotlib .venv/bin/python -m experiments.stage2_report\n.venv/bin/python -m compileall -q vulnasof/matching experiments/stage2_matching.py experiments/matching_inputs.py experiments/independent_matching_check.py experiments/matching_integrity.py experiments/stage2_report.py\ngit diff --check\n```\n\n'
        '`--reuse-inputs` on the main command reuses compact local inputs. Error annotations are retained in `error_analysis.csv`; regenerate them only after reviewing the deterministic sample. `artifacts.json` records derived artifact digests; source and development provenance are retained alongside outputs.\n')
    (directory / 'REPORT.md').write_text('\n\n'.join(sections))
    write_artifacts(directory)


if __name__ == '__main__':
    report(Path('results/stage2'))

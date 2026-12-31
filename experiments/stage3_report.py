"""Render recovery results and explicit limitations from retained experiment tables."""
from collections import Counter, defaultdict
from datetime import date
import csv
import json
from pathlib import Path
import re

from vulnasof.signals.files import write_csv


def read_csv(path):
    with path.open() as handle:
        return list(csv.DictReader(handle))


def percent(value):
    return f'{100 * float(value):.1f}%' if value != '' else '—'


def metrics(row):
    return percent(row['matchable_share']) + ' / ' + percent(row['micro_precision'])


def table(lines, headers, rows):
    lines.append('| ' + ' | '.join(headers) + ' |')
    lines.append('| ' + ' | '.join('---' for header in headers) + ' |')
    for row in rows:
        lines.append('| ' + ' | '.join(map(str, row)) + ' |')
    lines.append('')


def contributions(destination):
    counts = defaultdict(Counter)
    steps = [('threshold', 'cna-normalised', 'threshold-control'), ('vendor-prefix', 'threshold-control', 'prefix'),
        ('qualifiers', 'prefix', 'qualifiers'), ('firmware-preference', 'qualifiers', 'firmware'),
        ('learned-alias', 'firmware', 'learned-alias'), ('description', 'learned-alias', 'description-candidates')]
    with (destination / 'predictions.jsonl').open() as handle:
        for line in handle:
            row = json.loads(line)
            truth = set(map(tuple, row['truth']))
            for rule, before, after in steps:
                previous = set(map(tuple, row['predictions'][before]['products']))
                current = set(map(tuple, row['predictions'][after]['products']))
                changes = counts[(row['cohort'], row['year'], row['moment'], rule)]
                changes['eligible'] += 1
                changes['recovered'] += not bool(previous & truth) and bool(current & truth)
                changes['lost'] += bool(previous & truth) and not bool(current & truth)
                changes['added_true'] += len((current - previous) & truth)
                changes['added_false'] += len((current - previous) - truth)
                changes['removed_true'] += len((previous - current) & truth)
                changes['removed_false'] += len((previous - current) - truth)
    rows = []
    fields = ['eligible', 'recovered', 'lost', 'added_true', 'added_false', 'removed_true', 'removed_false']
    for key, changes in sorted(counts.items()):
        row = list(key)
        for field in fields:
            row.append(changes[field])
        rows.append(row)
    write_csv(destination / 'rule_contributions.csv', ['cohort', 'year', 'moment', 'rule', *fields], rows)
    return counts


def main():
    destination = Path('results/stage3')
    settings = json.loads((destination / 'frozen_settings.json').read_text())
    pre_2023_observations = 0
    with (destination / 'alias_observations.jsonl').open() as handle:
        for line in handle:
            if json.loads(line)[0] >= date(2023, 1, 1).toordinal():
                break
            pre_2023_observations += 1
    sampling = json.loads((destination / 'sampling.json').read_text())
    manifest = json.loads((destination / 'llm_kit/manifest.json').read_text())
    independent = json.loads((destination / 'independent_check.json').read_text())
    heldout = read_csv(destination / 'heldout.csv')
    candidate_recall = read_csv(destination / 'candidate_recall.csv')
    rule_counts = contributions(destination)
    lookup = {}
    for row in heldout:
        lookup[(row['cohort'], row['publication_year'], row['moment'], row['method'])] = row
    headline_baseline = lookup[('kev', '2024', 'publication', 'cna-normalised')]
    headline_learned = lookup[('kev', '2024', 'publication', 'learned-alias')]
    headline_description = lookup[('kev', '2024', 'publication', 'description-candidates')]
    precision_preserved = float(headline_learned['micro_precision']) >= float(headline_baseline['micro_precision'])
    precision_finding = 'preserves' if precision_preserved else 'does not preserve'
    all_precision_improved = 0
    kev_precision_reduced = 0
    for year in ('2023', '2024', '2025', '2026'):
        all_precision_improved += float(lookup[('all', year, 'publication', 'description-candidates')]['micro_precision']) > float(lookup[('all', year, 'publication', 'cna-normalised')]['micro_precision'])
        kev_precision_reduced += float(lookup[('kev', year, 'publication', 'description-candidates')]['micro_precision']) < float(lookup[('kev', year, 'publication', 'cna-normalised')]['micro_precision'])
    lines = ['# Stage 3: publication-day product recovery', '',
        f'2024 KEV publication-day coverage / precision: **{metrics(headline_baseline)}** with the baseline, **{metrics(headline_learned)}** with learned-alias, and **{metrics(headline_description)}** with description fallback. Learned-alias **{precision_finding}** baseline precision. Coverage gains accompanied by lower precision do not establish precision-preserving recovery.', '',
        f'Description fallback increases all-CVE sample micro precision in **{all_precision_improved}/4 publication-year strata**; KEV micro precision decreases in **{kev_precision_reduced}/4 strata**. These are separate cohort results.', '',
        'All computations used local files, without network access or commits. The Stage-2 source caches and the pinned schema-5 release are unchanged. Follow-up ends 2026-10-26.', '',
        '## Methods and temporal boundaries', '',
        '* `cna-normalised`: unchanged Stage-2 normalized vendor blocking and best Levenshtein product ties at 0.85. Its KEV publication results reproduce Stage 2 exactly.',
        '* `learned-alias`: clean both CNA and dictionary product names by removing repeated vendor prefixes, explicit/dotted version tails, and series/firmware words; then prefer available OS (`o`) over hardware (`h`) for the same cleaned device identity. Bare model numbers and release years are retained. Matching uses the frozen recovery threshold. A supported learned name-pair consensus overrides rule output before the firmware preference.',
        '* Training uses dated CNA/ADP and vulnerable NVD CPE states only, never terminal truth. Singleton CNA/CPE pairs align directly; multi-product states align equal cleaned products across vendors, or same-vendor products with similarity ≥0.85. Distinct CVEs vote on complete aligned target sets; revised/withdrawn states replace/remove that CVE’s vote. Every query freezes observations strictly before its calendar month, excludes its own CVE, and admits only previously published contributors and dictionary products created by the query day. This is rolling supervised adaptation with frozen settings; earlier held-out-period CVEs can train later predictions only after their dated NVD CPEs appear.',
        '* `description-candidates`: retain learned-alias output when at least one complete non-placeholder affected name exists. Otherwise extract bounded leading / “in …” / “affects …” phrases ending at version markers or selected verbs; try one-to-three-word vendor prefixes and match using the same rules and aliases. No learned NLP model runs.',
        '* `llm-select` inputs: retrieve at most 20 distinct dated product triples from a 400-item lexical pool, using description tokens (first 800 characters), complete non-placeholder CNA name pairs, bounded mentions, normalized-product trigrams (weight 0.15), vendor equality, Levenshtein similarity, and boosted dated recovery matches. Creation filtering precedes ranking; no future corpus-frequency statistics or truth enter retrieval. The model kit uses actual earliest-created dictionary CPE entries as representatives of these triples. Titles are generated from dated attributes; historical editorial titles cannot be reconstructed.', '',
        'All methods use UTC day close and Stage-2 publication/rejection/pause gates. Publication queries use day-0 text; evidence/listing queries use the text and dictionary visible on those respective days. Before-publication labels yield known empty predictions. “All” evidence/listing results use the sampled cohort and exclude missing labels explicitly; they do not invent non-KEV listing dates.', '',
        '## Development and frozen choices', '',
        f'Development: {sampling["development"]:,} CVEs with truth published before 2023, selected by smallest SHA256(`stage3-development:` + identifier), from {sampling["development_pool"]:,}. Every grid evaluation uses publication-day inputs and walk-forward aliases. The 27-point grid uses thresholds 0.85/0.90/1.0, support 1/2/3 and consensus 0.8/0.9/1.0. Selection maximizes F0.5 of micro precision and CVE matchable share, then higher precision/support/consensus/threshold.', '',
        f'Frozen recovery threshold **{settings["recovery_threshold"]}**, minimum distinct-CVE support **{settings["minimum_support"]}**, consensus **{settings["confidence"]}**. The three deterministic rules and the lexical retrieval recipe were prescribed before held-out evaluation; retrieval settings were validated on development and not tuned on later years. `frozen_settings.json` retains all IDs, every grid count, and development candidate results. Its digest was written before held-out evaluation and is pinned in the kit.', '',
        f'Development candidate recall: {settings["development_candidate_counts"]["matched"]}/{settings["development_candidate_counts"]["eligible"]} ({100 * settings["development_candidate_counts"]["matched"] / settings["development_candidate_counts"]["eligible"]:.1f}%).', '',
        f'The local histories contain **{pre_2023_observations} alias observations before 2023**. Support/consensus settings therefore cannot be empirically distinguished on development here; the three-support/unanimity choice follows the declared conservative tie break. It is not an empirically validated alias threshold.', '',
        'The development split is by CVE publication, not a claim of a historical pre-2023 freeze. Its terminal-NVD scoring convention can include later analyses of old CVEs. Error-analysis-inspired rule families were requested from the already-reviewed Stage-2 errors, so the later-year comparison is held out from numerical tuning, not an untouched hypothesis-generation sample.', '',
        f'Held-out all-CVE evaluation: {sampling["all_sample"]:,} of {sampling["all_truth_pool"]:,} truth-eligible CVEs, equal allocation of 5,000 to each publication year (seed {sampling["seed"]}). This supports year-specific estimates; an unweighted pooled estimate would overweight smaller annual populations. Every KEV CVE in the publication range is considered; those without terminal vulnerable products are listed in exclusions. The model kit additionally includes CVEs without truth.', '',
        '## Candidate recall at publication', '',
        'Recall is the share of truth-eligible CVEs with at least one true product among the 20 candidates, the ceiling for CVE matchability by this candidate selector. It is not full product-set recall. Product-level recall and full-set retrieval counts are retained in `candidate_recall.csv`; missing text remains in the denominator.', '']
    rows = []
    for row in candidate_recall:
        rows.append([row['cohort'], row['publication_year'], row['eligible'], row['matched'], percent(row['candidate_recall']), percent(row['micro_product_recall'])])
    table(lines, ['Cohort', 'Year', 'Eligible', 'Hit', 'Candidate recall', 'Micro product recall'], rows)
    lines.extend(['## Held-out coverage and precision', '',
        'Every cell is **CVE matchable share / micro product precision**. Truth is terminal NVD vulnerable-only `(part,vendor,product)` sets; versions, prerequisites and Boolean applicability are excluded. A correct intersection makes a CVE matchable; micro precision counts every returned product, including extras. Empty-output precision is undefined. `heldout.csv` retains macro precision, uncertainty, missing/outside labels, before-publication counts, and all integer numerators. Unknown source states are not silently converted into absence.', ''])
    for cohort in ('all', 'kev'):
        for moment in ('publication', 'evidence', 'kev_listing'):
            lines.extend([f'### {cohort}: {moment}', ''])
            rows = []
            for year in ('2023', '2024', '2025', '2026'):
                baseline = lookup[(cohort, year, moment, 'cna-normalised')]
                rows.append([year, baseline['eligible'], baseline['missing_label'], baseline['outside_followup'],
                    metrics(baseline), metrics(lookup[(cohort, year, moment, 'learned-alias')]),
                    metrics(lookup[(cohort, year, moment, 'description-candidates')])])
            table(lines, ['Year', 'Eligible', 'Missing label', 'After cutoff', 'cna-normalised', 'learned-alias', 'description-candidates'], rows)
    lines.extend(['## Separate rule contributions', '',
        'The following are sequential KEV publication-day ablations. “Threshold” applies the selected threshold without name transformations; prefix, qualifiers, and firmware preference each add one rule at that same frozen threshold. Recovered/lost counts compare correct-intersection status with the preceding step. Added/removed true and false product counts, all years, all cohorts, and all moments are in `rule_contributions.csv`. Contributions depend on this declared order; they are not additive isolated causal effects.', ''])
    rows = []
    for year in ('2023', '2024', '2025', '2026'):
        for rule, method in (('threshold', 'threshold-control'), ('vendor-prefix', 'prefix'), ('qualifiers', 'qualifiers'),
                ('firmware-preference', 'firmware'), ('learned-alias', 'learned-alias'), ('description', 'description-candidates')):
            counts = rule_counts[('kev', year, 'publication', rule)]
            rows.append([year, rule, counts['recovered'], counts['lost'], metrics(lookup[('kev', year, 'publication', method)])])
    table(lines, ['Year', 'Added step', 'Recovered CVEs', 'Lost CVEs', 'Coverage / precision'], rows)
    qualifier_changes = rule_counts[('kev', '2024', 'publication', 'qualifiers')]
    firmware_changes = rule_counts[('kev', '2024', 'publication', 'firmware-preference')]
    alias_changes = rule_counts[('kev', '2024', 'publication', 'learned-alias')]
    lines.extend([f'In the 2024 KEV publication ablation, qualifier stripping adds {qualifier_changes["added_true"]} true and {qualifier_changes["added_false"]} false product predictions. Firmware preference removes {firmware_changes["removed_false"]} false predictions. The subsequent learned-alias step adds {alias_changes["added_true"]} true / {alias_changes["added_false"]} false products and removes {alias_changes["removed_true"]} true / {alias_changes["removed_false"]} false products. Broad qualifier collisions are the largest observed precision cost in this declared ablation order; learned aliases improve on that rule stack but do not restore baseline KEV precision.', ''])
    baseline = lookup[('kev', '2024', 'publication', 'cna-normalised')]
    learned = lookup[('kev', '2024', 'publication', 'learned-alias')]
    description = lookup[('kev', '2024', 'publication', 'description-candidates')]
    remainder = int(baseline['eligible']) - int(baseline['matched'])
    delta = int(description['matched']) - int(baseline['matched'])
    lines.extend([f'For 2024 KEV publication-day inputs: baseline {baseline["matched"]}/{baseline["eligible"]} at {percent(baseline["micro_precision"])} precision; learned aliases {learned["matched"]}/{learned["eligible"]} at {percent(learned["micro_precision"])}; description fallback {description["matched"]}/{description["eligible"]} at {percent(description["micro_precision"])}. Net change is {delta:+d} matched CVEs, {100 * delta / remainder:.1f}% of the baseline remainder. Precision changes are measured, not guaranteed: the yearly and per-moment tables expose any loss. No settings were changed after these results.', '',
        '## Model input kit and reply evaluation', '',
        f'`llm_kit/` contains **{manifest["counts"]["records"]:,} unique CVEs**, including **{manifest["counts"]["kev"]:,} KEV**, the seeded **10,000**-CVE non-KEV year-stratified sample (seed {sampling["kit_other_seed"]}), and **{manifest["counts"]["post_model_release"]:,}** CVEs published 2026-08-14 through 2026-10-26; overlaps are deduplicated. Unknown day-0 descriptions: {manifest["counts"]["unknown_description"]:,}; unknown affected states: {manifest["counts"]["unknown_affected"]:,}; empty candidate lists: {manifest["counts"]["no_candidates"]:,}.', '',
        '`inputs.jsonl.gz` stores the identifier only as the local `cve_id` key and sends only `model_input`: day-0 description, CNA/ADP vendor/product entries, and candidate CPE names/titles/IDs. CVE references embedded in any model-facing field are redacted. The Chinese README, prompt, standalone copy of the existing batch client, and manifest with exact byte sizes and SHA-256 digests are included. A local `source_unknown` flag preserves source uncertainty during reply evaluation and is never sent to the model. The batch client supports gzip and explicit model-facing fields and is tested through an injected fake server.', '',
        f'Compressed input size: **{manifest["files"]["inputs.jsonl.gz"]["bytes"]:,} bytes**. Total kit size including its manifest: **{sum(path.stat().st_size for path in (destination / "llm_kit").iterdir() if path.is_file()):,} bytes**.', '',
        '`vulnasof/matching/llm_selection.py` accepts only strict JSON selecting listed numeric candidate IDs with a nonempty verbatim passage from the description/affected entry, or explicit none. Candidate titles cannot support a choice. Invalid JSON, foreign IDs, booleans as IDs, invented evidence and inconsistent none/selected answers are rejected. `experiments.stage3_evaluate_replies` rejects foreign/duplicate reply keys, counts missing/error/truncated/invalid replies, reports complete-kit and valid-reply denominators, and breaks results down by year, KEV and post-model-release subsets. No-truth inputs are counted but not scored as false positives. Hand-written replies exercise both parsing and precision evaluation.', '',
        '## Verification and limits', '',
        f'Independent check: **{"PASS" if independent["pass"] else "FAIL"}**, {independent["prediction_sets_compared"]} 2024 KEV publication-day product sets and uncertainty flags; independently recomputed coverage {percent(independent["matchable_share"])} and precision {percent(independent["micro_precision"])}. It independently reads the Stage-2 serialized source caches, reconstructs training events and monthly votes, and implements scalar edit distance, normalization, rules and aggregation. It shares the pinned source caches with the main run, so it does not independently revalidate Stage 1’s reconstruction.', ''])
    test_text = (destination / 'tests_after.log').read_text()
    test_counts = re.findall(r'Ran (\d+) tests', test_text)
    if not test_counts or 'FAILED (' in test_text or not re.search(r'^OK$', test_text, re.MULTILINE):
        raise ValueError('The full test suite has no passing summary')
    lines.extend([f'Complete test suite: **{test_counts[-1] if test_counts else "not recorded"} passing**, baseline **290**. Tests cover walk-forward visibility, monthly boundaries, contributor self-exclusion/revision/support, every deterministic rule, placeholder/unknown handling, future dictionary exclusion, transformation collisions, the 20-candidate cap, identifier redaction, compressed-kit batch requests, parser restrictions and reply evaluation. An additional retained check confirms identical retrieval on 50 development cases before/after exact performance optimizations (`retrieval_equivalence.json`). Compilation and `git diff --check` are recorded separately.', '',
        'Unfinished by design: the language-model run is not part of this task; there are no empirical `llm-select` precision/coverage results or model comparisons. The parser checks evidence provenance, not whether a quotation semantically proves applicability. Historical editorial CPE titles/deprecations, unobserved earlier CNA/ADP changes, hidden first-evidence dates and semantic completeness of terminal NVD truth cannot be determined offline. 2025–2026 KEV earliest-evidence dates are missing in this release; those zero eligible denominators are not zero coverage. The all-CVE sample has one 2025 evidence label, dated before NVD publication, and none in 2026. Selection on final NVD truth excludes the unanalysed backlog, and the post-model-release cohort includes many such unscorable CVEs. Pre-2023 baseline assumptions and daily rather than intra-day timing are inherited from Stage 2. Generated attribute titles are a deliberate limitation, not reconstructed original dictionary titles.', '',
        '## Reproduction', '', '```sh',
        '.venv/bin/python -m experiments.stage3_recovery',
        '.venv/bin/python -m experiments.independent_recovery_check',
        '.venv/bin/python -m unittest discover -s tests > results/stage3/tests_after.log 2>&1',
        '.venv/bin/python -m experiments.stage3_report',
        '.venv/bin/python -m experiments.stage3_integrity',
        '.venv/bin/python -m compileall -q vulnasof/matching experiments/stage3* experiments/independent_recovery_check.py',
        'git diff --check', '```', '',
        'No network is needed for these commands. Model execution is documented separately in the Chinese kit README and was not performed. The primary predictions, candidates, alias observation audit, development grid, exclusions, ablations, source provenance and output digests remain under `results/stage3/`.'])
    (destination / 'REPORT.md').write_text('\n'.join(lines) + '\n')


if __name__ == '__main__':
    main()

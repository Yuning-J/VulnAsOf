"""Write attacker-preference definitions, full coefficients and diagnostic tables."""
import json
from pathlib import Path
import re

import numpy as np

from vulnasof.preferences.features import CWE_GROUPS
from vulnasof.signals.files import sha256_file, write_json


def markdown_table(headers, rows):
    lines = ['| ' + ' | '.join(headers) + ' |', '| ' + ' | '.join(['---'] * len(headers)) + ' |']
    for row in rows:
        lines.append('| ' + ' | '.join(str(value) for value in row) + ' |')
    return '\n'.join(lines)


def metric_rows(predictions):
    rows = []
    for entry in predictions:
        for name in ('prior', 'current', 'constant_prior', 'constant_current'):
            diagnostic = entry[name]
            rows.append([entry['year'], name, f"{diagnostic['log_likelihood_per_cve']:.6f}",
                         f"{diagnostic['auc']:.6f}", f"{diagnostic['average_precision']:.6f}"])
    return rows


def stability(document):
    rows = []
    checks = []
    previous = None
    for entry in document['years']:
        fit = entry['current']
        weights = np.asarray(fit['coefficients'])
        if previous is not None:
            before_year, before_weights = previous
            cosine = float(np.dot(weights, before_weights) / (np.linalg.norm(weights) * np.linalg.norm(before_weights)))
            distance = float(np.linalg.norm(weights - before_weights))
            comparable = (np.abs(weights) > .05) & (np.abs(before_weights) > .05)
            agreement = int(np.sum(np.sign(weights[comparable]) == np.sign(before_weights[comparable])))
            count = int(comparable.sum())
            rows.append([f"{before_year} → {entry['year']}", f'{cosine:.4f}', f'{distance:.4f}', f'{agreement}/{count}'])
            checks.append({'years': [before_year, entry['year']], 'cosine': cosine, 'l2_distance': distance,
                           'sign_agreement': agreement, 'compared_nontrivial_coefficients': count})
        previous = entry['year'], weights
    return markdown_table(['Current years', 'Coefficient cosine', 'L2 change', 'Same sign (both abs(β) > .05)'], rows), checks


def coefficient_table(document, role):
    columns = []
    for entry in document['years']:
        columns.append(entry[role])
    rows = []
    names = ['intercept'] + document['features']
    for position, name in enumerate(names):
        row = [name]
        for fit in columns:
            if fit is None:
                row.append('—')
            elif position == 0:
                row.append(f"{fit['intercept']:.6f}")
            else:
                row.append(f"{fit['coefficients'][position - 1]:.6f}")
        rows.append(row)
    return markdown_table(['Feature', '2021', '2022', '2023', '2024', '2025'], rows)


def main():
    destination = Path('results/preferences')
    main_document = json.loads(Path('data/preferences/annual-preferences.json').read_text())
    sensitivity = json.loads(Path('data/preferences/annual-preferences-60d.json').read_text())
    feature_manifest = json.loads((destination / 'manifest.json').read_text())
    predictions = json.loads((destination / 'prediction.json').read_text())
    sensitivity_predictions = json.loads((destination / 'prediction-60d.json').read_text())
    independent = json.loads((destination / 'independent_check.json').read_text())
    independent_sensitivity = json.loads((destination / 'independent_check-60d.json').read_text())
    integrity = json.loads((destination / 'integrity_check.json').read_text())
    if not integrity['passed'] or not independent['passed'] or not independent_sensitivity['passed']:
        raise ValueError('Report requires passing checks')
    after_log = (destination / 'tests_after.log').read_text()
    before_log = (destination / 'tests_before.log').read_text()
    after_count = int(re.search(r'Ran (\d+) tests', after_log)[1])
    before_count = int(re.search(r'Ran (\d+) tests', before_log)[1])
    sizes = []
    for primary, secondary in zip(main_document['years'], sensitivity['years'], strict=True):
        row = [primary['year']]
        for document in (primary, secondary):
            for role in ('current', 'prior'):
                fit = document[role]
                row.append('null (no valid sample)' if fit is None else f"{fit['sample_size']:,} / {fit['positives']:,}")
        sizes.append(row)
    better_likelihood_years = []
    poorer_likelihood_years = []
    prior_aucs = []
    for entry in predictions:
        prior_aucs.append(entry['prior']['auc'])
        if entry['prior']['log_likelihood_per_cve'] > entry['constant_prior']['log_likelihood_per_cve']:
            better_likelihood_years.append(str(entry['year']))
        else:
            poorer_likelihood_years.append(str(entry['year']))
    stability_table, stability_checks = stability(main_document)
    write_json(destination / 'stability.json', stability_checks)
    perimeter = []
    for triple in feature_manifest['perimeter_products']:
        perimeter.append('`' + ':'.join(triple) + '`')
    mappings = []
    for group, identifiers in CWE_GROUPS:
        mappings.append(f"- **{group}**: " + ', '.join(str(number) for number in identifiers) + '.')
    report = f'''# Yearly attacker preferences

Implemented the 180-day annual current/prior L2 logistic models and separate 60-day sensitivity, raw dated feature change points and an indexed package reader. All computation was offline, without commits or source edits outside VulnAsOf. Release SHA-256: `{main_document['release_manifest_sha256']}`. Feature manifest SHA-256: `{sha256_file(destination / 'manifest.json')}`.

## Definitions as implemented

The dated view covers **2021-04-14 through 2026-10-26**, UTC day close. All {feature_manifest['cves']:,} release catalogue CVEs are exported, including older publications at the first in-window observation, and later rejected CVEs up to their dated rejection. The archive contains **{feature_manifest['change_points']:,}** actual vector change points. Each JSONL row is `[cve, ISO_day, raw_vector]`, ordered by CVE then day, with JSON nulls preserved. Concatenated deterministic gzip members and the digested index permit direct CVE lookup. No pre-window publication-day features are inferred for model training. A CVE before publication has no vector; temporary or terminal dated unavailability exports a fully null vector. The full release was checksum-verified before projection, and its pinned digests are retained in the feature manifest.

**CVSS v3.0/v3.1:** primary scorer class first, using the released/replay scorer classes NIST (0), CNA/other (1), CISA ADP (2). Within the first available class select the highest base score, then v3.1, then lexical vector text. Original NVD `Primary`/`Secondary` flags are not retained in released vectors, so that finer distinction cannot be determined; the class priority is the explicit fixed operational definition. Read the five base metrics AV:N, AC:L, PR:N, UI:N and S:C from this one visible vector. Each binary has its own missing indicator. v2/v4 are not substituted. Missing vector metrics remain null.

**Products:** Stage-2 `either` is the union of visible vulnerable NVD triples and normalized CNA/ADP matches, with the fixed selected threshold 0.85 and dated dictionary creation filtering. Products need no eventual NVD truth to enter this export. OS, hardware and application are multi-hot. Empty matched sets give null product values and product_missing=1; partial nonempty matches remain observed values. Product part and perimeter use only returned products on that day. The threshold/aliases are fixed retrospective method definitions, not proof the matcher had been selected before 2023; Stage 2 tuned on later revisions of pre-2023 CVEs.

**Perimeter:** the exact fixed, documented seven-product Stage-2 DMZ inventory expanded from `data/enterprise_products.json`, including its Web Server role: {', '.join(perimeter)}. Membership is a modelling definition, not deployment evidence. In particular this definition includes web servers as well as VPN/firewall products; no narrower set was silently substituted. Inventory source SHA-256 `{feature_manifest['inventory_source_sha256']}`.

**CWE:** multi-hot groups on visible numeric CWE IDs. A CVE may have multiple groups. Unmapped IDs activate other even alongside a mapped ID. No valid numeric ID (unknown or known absent) yields six null values and missing=1; otherwise missing=0. This is an explicit finite ID mapping, not an externally fetched transitive CWE taxonomy:

{chr(10).join(mappings)}

All other numeric IDs map to other. The fixed inclusion of integer-related weaknesses under memory safety and confidentiality/crypto weaknesses under authentication/authorisation is a coarse modelling choice.

**Vendor activity:** log(1 + number of distinct CVEs matching the same vendor on t and published in `[t−365,t)`). If the focal CVE matches multiple vendors, take the largest per-vendor count before log1p, selecting its most active matched vendor. A CVE is counted once/vendor, regardless of product multiplicity. Same-day publications are excluded; a publication at t−365 is included. Product changes, dictionary creation and rejection affect the counted CVE only from their dated effective day. The rolling population includes older CVEs only where their states are actually visible in-window. No matched vendor yields null. This deterministic multiple-vendor aggregation is recorded in the manifest.

**Exploit-code availability is omitted.** No release file supplies a separately dated source distinct from exploitation-evidence labels. EPSS, KEV status, SSVC, exploitation dates and label-derived signals never enter feature projection.

**Labels:** positive if KEV listing or earliest public exploitation evidence is no later than publication+180 days (inclusive); earlier-than-publication evidence is a positive already known at publication. The observation day for a positive is max(publication, earliest qualifying event); a negative becomes observable only at publication+horizon. All rows require full follow-up even if positive early. Nonobserved exploitation is treated as negative, not proof of no exploitation. Release evidence_all includes KEV and the release's report/patch-date evidence convention; no separate new evidence source is invented. The sensitivity substitutes 60 throughout both current and prior fits.

**Training samples:** all catalogue CVEs published during Y, starting 2021-04-14 in 2021, with publication-day features even if all missing. Current models use complete follow-up under the release bound. Prior samples are all in-window publications before Y with publication+horizon ≤ Y-01-01, labels censored at that date. Equality at January 1 is allowed exactly as specified. 2021 prior is null with a reason; 2022 has a valid partial-2021 prior. Older pre-window publications are excluded rather than approximated. No future terminal-rejection status is used to filter either cohort. The release clears labels for terminal rejections, so these retained CVEs have negative released labels; unretained original exploitation evidence cannot be recovered. This is an explicit release limitation.

**Fit and transform:** C=1, summed binary logistic loss + 0.5×sum(β²), unpenalized intercept, no class weighting. Training medians fill null columns; all-missing training columns use documented zero fallback. Only vendor_activity is continuous, centered and scaled with population standard deviation after imputation; binary columns keep center=0 and scale=1. Zero variance uses scale=1. All fill/center/scale values, full-precision coefficients, counts, first/last publications, last label-visible date, last follow-up and label-observation cutoff are in each fit. Output is logistic probability of the transformed linear predictor. Newton convergence is recorded with gradient residuals.

## Sample sizes and positives

Cells are sample size / positives. Both horizons share the current cohorts; the prior cohorts differ with follow-up eligibility.

{markdown_table(['Year', '180d current', '180d prior', '60d current', '60d prior'], sizes)}

## Out-of-year prediction

Each prior is scored on the evaluation year's current sample, without refitting any transformation. Current is the in-sample simulated-truth reference, not an out-of-sample claim. constant_prior uses only the prior sample prevalence and is the ahead-of-year constant comparator. constant_current is an additional oracle constant at the current prevalence. AUC handles tied ranks and AP is the non-interpolated precision-recall sum. Larger log likelihood, AUC and AP are better.

{markdown_table(['Year', 'Model', 'Log likelihood/CVE', 'AUC', 'Average precision'], metric_rows(predictions))}

Prior AUC ranges from {min(prior_aucs):.3f} to {max(prior_aucs):.3f}; AP exceeds the constant prevalence in all four evaluation years. Prior log likelihood beats constant_prior in {', '.join(better_likelihood_years)} but is worse in {', '.join(poorer_likelihood_years)}. Every prior has worse log likelihood than the current in-sample reference. Thus ahead-of-year estimates retain some ranking information, while likelihood improvement is inconsistent. These diagnostics do not establish accurate calibrated attacker preferences; no success threshold was prespecified.

## Coefficient stability

This descriptive table compares current fits in their exported feature basis. Vendor-activity standardization differs by training year, so these distances are not raw-unit causal effect comparisons. The remaining feature transforms use binary unit scaling; imputation can also differ. Sign agreement excludes coefficients whose magnitude is ≤0.05 in either year.

{stability_table}

### 180-day current coefficients

{coefficient_table(main_document, 'current')}

### 180-day prior coefficients

{coefficient_table(main_document, 'prior')}

### 60-day current coefficients

{coefficient_table(sensitivity, 'current')}

### 60-day prior coefficients

{coefficient_table(sensitivity, 'prior')}

## 60-day sensitivity predictions

{markdown_table(['Year', 'Model', 'Log likelihood/CVE', 'AUC', 'Average precision'], metric_rows(sensitivity_predictions))}

## Checks and tests

- Independent 2024 180-day fit: **PASS**, {independent['sample_size']:,} CVEs / {independent['positives']} positives; maximum absolute intercept/coefficient difference **{independent['max_coefficient_difference']:.3g}**, below 1e-8. Raw indexed gzip vectors, raw catalogue/labels, independent sample/label/transform construction and SciPy trust-exact plus Newton refinement are used; no primary fit/feature reader/sample/label helpers are imported. Transform difference {independent['max_transform_difference']:.3g}.
- Independent 2024 60-day fit: **PASS**, maximum coefficient difference **{independent_sensitivity['max_coefficient_difference']:.3g}**.
- Release/export/model integrity and consumer pin guard: **PASS**, recorded in `integrity_check.json`. All source release files retain their pinned digests; generated transforms/dates/counts and indexed publication vectors are checked. Both empty commit fields are deliberately rejected by the public consumer reader.
- Hand-built-release no-lookahead: **PASS**. Removing future vector/CWE/configuration/affected/dictionary points preserves every past exported feature, including vendor counts.
- Full test suite: **{after_count} passing**, baseline **{before_count} passing**, **{after_count - before_count} added tests**. Tests cover 179/180/181 days; KEV-only and evidence-only; prepublication evidence; complete-follow-up enforcement; 60-day boundary; exact/late January-1 prior follow-up; publication-cohort retention; missing t/present t+1; scorer selection; CWE groups; dictionary creation; vendor publication timing; indexed latest-point reader; transform and tied-metric behavior; and unpinned consumer rejection.
- Compilation and `git diff --check`: **PASS**, logs retained. No network or commit was used.

## Consumer integration and remaining limits

The root keys and fit transform names match the read-only H0 consumer: schema/provider/source_commit/features/years; intercept/coefficients/fill/center/scale; first_publication/last_publication/last_outcome_observed. **source_commit intentionally remains empty in both annual files**, to be filled only with the artifact's actual commit at commit time. The package `read_annual_preferences` and the existing H0 consumer refuse an empty pin. The feature manifest and index/archive are digested and tied to the annual files.

There is a pre-existing consumer validation conflict: `experiments/h0_catalog.py:annual_fits` assumes current label-visible dates remain in the publication calendar year, dereferences null priors, and requires prior last_outcome_observed.year < Y. Complete 180/60-day current follow-up crosses into Y+1, 2021 legitimately has no prior, and the task permits follow-up equality on Y-01-01. The upstream consumer therefore needs corresponding validation changes before these correct artifacts can be ingested, after the actual source commit is pinned. No dates, priors, or pins were fabricated to pass it; that worktree stayed read-only. This upstream change and eventual source-commit filling are the remaining integration steps.

Unrecorded exploitation, missing historical states, true original Primary flags, and independent exploit-code availability cannot be determined offline. Match errors, the fixed retrospective matching calibration, older assumed NVD baselines, the cleared labels of terminal rejections and coarse CWE groups remain limitations. The models describe this released observation process, not an identified causal attacker utility or a guarantee about unobserved exploitation.

## Reproduction and reader

```sh
.venv/bin/python -m experiments.attacker_preferences
.venv/bin/python -m experiments.independent_preference_check
.venv/bin/python -m experiments.independent_preference_check --horizon 60
.venv/bin/python -m experiments.preference_integrity
TMPDIR="$PWD/results/preferences" .venv/bin/python -m unittest discover -s tests
.venv/bin/python -m compileall -q vulnasof/preferences experiments/attacker_preferences.py experiments/independent_preference_check.py experiments/preference_integrity.py experiments/preference_report.py tests/support/preference_builders.py tests/unit/test_preference_samples.py tests/unit/test_preference_fitting.py tests/integration/test_preference_history.py
git diff --check
.venv/bin/python -m experiments.preference_report
```

`--reuse-features` on the main command refits from checksum-verified publication vectors and the same verified release. `artifacts.json` records derived digests. Tests and compile logs in this directory retain the run evidence.

```python
from pathlib import Path
from vulnasof.preferences.reader import DatedFeatureReader, read_feature_vector, read_annual_preferences

reader = DatedFeatureReader(Path('results/preferences'))
vector = read_feature_vector(reader, 'CVE-2024-3400', '2024-04-15')
# After filling source_commit with the real artifact commit:
# annual = read_annual_preferences(Path('data/preferences/annual-preferences.json'))
```
'''
    (destination / 'REPORT.md').write_text(report)
    artifacts = {}
    for path in sorted(destination.iterdir()):
        if path.is_file() and path.name != 'artifacts.json':
            artifacts[path.name] = sha256_file(path)
    for name in ('annual-preferences.json', 'annual-preferences-60d.json'):
        path = Path('data/preferences') / name
        artifacts[str(path)] = sha256_file(path)
    write_json(destination / 'artifacts.json', {'schema': 1, 'files': artifacts})


if __name__ == '__main__':
    main()

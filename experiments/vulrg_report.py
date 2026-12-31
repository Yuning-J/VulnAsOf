"""Render the fixed VulRG replay tables and their methodological limits."""
import csv
import json
import re

from experiments.vulrg_replay import BASELINES, DESTINATION, VARIANTS
from vulnasof.signals.files import sha256_file, write_json


def read_csv(name):
    with (DESTINATION / name).open() as handle:
        return list(csv.DictReader(handle))


def interval(row, field, lower, upper, scale=100):
    return f"{float(row[field])*scale:.2f} [{float(row[lower])*scale:.2f}, {float(row[upper])*scale:.2f}]"


def outcome_table(rows, cohort):
    lines = ['| c | Policy | Pre-empted / addressable | Coverage % [95% CI] | Exposure days [95% CI] |',
             '| --- | --- | --- | --- | --- |']
    for row in rows:
        if row['cohort'] != cohort:
            continue
        name = row['policy'] if row['policy'].startswith('Bare-') else 'KEV-first ' + row['policy']
        coverage = interval(row, 'coverage', 'coverage_lower_95', 'coverage_upper_95')
        exposure = interval(row, 'mean_exposure', 'exposure_lower_95', 'exposure_upper_95', 1)
        lines.append(f"| {row['capacity']} | {name} | {row['preempted']} / {row['addressable']} | {coverage} | {exposure} |")
    return '\n'.join(lines)


def availability_table(rows, scope):
    lines = ['| Year | Policy | c | CVEs or CVE-days | All three % | Two % | One % | None % |',
             '| --- | --- | --- | --- | --- | --- | --- | --- |']
    for row in rows:
        if row['scope'] != scope or (row['policy'] and row['policy'] not in VARIANTS):
            continue
        shares = []
        for count in (3, 2, 1, 0):
            shares.append(f"{100*float(row['share_' + str(count)]):.2f}")
        lines.append(f"| {row['year']} | {row['policy'] or 'All new CVEs'} | {row['capacity'] if row['policy'] else '-'} | {int(row['total']):,} | " + ' | '.join(shares) + ' |')
    return '\n'.join(lines)


def contrast_table(rows, cohort):
    lines = ['| c | Contrast (all KEV-first) | Difference pp [95% CI] | p | Holm p (six contrasts) |',
             '| --- | --- | --- | --- | --- |']
    for row in rows:
        if row['cohort'] != cohort:
            continue
        difference = interval(row, 'difference', 'lower_95', 'upper_95')
        lines.append(f"| {row['capacity']} | {row['first']} minus {row['second']} | {difference} | {float(row['p_value']):.4f} | {float(row['holm_p_value']):.4f} |")
    return '\n'.join(lines)


def main():
    outcomes = read_csv('outcomes.csv')
    contrasts = read_csv('contrasts.csv')
    availability = read_csv('availability.csv')
    metadata = json.loads((DESTINATION / 'run.json').read_text())
    checks = json.loads((DESTINATION / 'checks.json').read_text())
    tests = (DESTINATION.parent / 'tests_after.log').read_text()
    test_count = re.search(r'Ran (\d+) tests', tests).group(1)
    if not tests.rstrip().endswith('OK') or checks['status'] != 'PASS':
        raise ValueError('Tests and verification must pass before reporting')
    sections = [
        '# VulRG exploitation-likelihood rule in the continuous replay',
        'This is a fixed, retrospective **binary-evidence adaptation** of the revised VulRG exploitation-likelihood component. It does not reproduce VulRG graph risk or patch rankings. No weights, missingness rules or thresholds were tuned. Choices were recorded in [definition.json](../../vulrg/definition.json) before any replay outcome was read. The prospective freeze record and protocol are unchanged; these results are exploratory.',
        '## Definitions and primary-text checks',
        'The supplied revised paper, p. 9, Definition 9, says: “Exploit likelihood $EL_{v_k}$ of a vulnerability $v_k$ quantifies the potential for exploitation based on the vulnerability’s characteristics and threat intelligence, calculated using:” Equation (7) immediately below it prints **$EL=\\alpha S^{likelihood}/10+\\beta EPSS+\\gamma ExploitScore$**. The denominator **10** was visually verified; the fallback division by 3.9 is therefore inapplicable.',
        'Section 5.3, p. 20, states: “We use weights α = 0.3, β = 0.4, and γ = 0.3 for exploit likelihood calculation, and δ = 0.5 and θ = 0.5 for propagation likelihood calculation.” Only the EL weights are used here.',
        'The revised p. 9 also says: “ExploitScore($v_k$) is a continuous score in [0, 1] combining (i) the probability of a known exploit being available, (ii) predicted exploit probability from threat intelligence, and (iii) the estimated likelihood of a zero-day.” Equation (8) leaves its η weights and acquisitions unspecified. The revised supplement, Table 9, calls γ the “Weight for exploit existence in exploit likelihood”; revised Table 10 and original supplemental Table III print binary **Exploit Exists** values. Neither supplement supplies historical acquisition days or a reproducible continuous ExploitScore. The requested observed public evidence indicator below replaces that continuous model; exploit code and observed exploitation are combined by the task definition.',
        'Section 4.2, p. 13, states: “To address this, we also cross-check databases like ExploitDB and CVEDetails to gather critical information on available exploits and ransomware associated with vulnerabilities.” Our evidence component uses dated CISA ADP, inthewild, MSRC and KEV signals instead of reproducing their undated ExploitDB/CVEDetails acquisitions, continuous threat estimates or ransomware term. The inthewild exploit rows may point to code repositories, including ExploitDB; this does not establish equivalence with the paper’s acquisitions.',
        '- **CVSS component:** unrounded CVSS v3.0/v3.1 exploitability computed with `cvss.CVSS3.esc`, divided by 10. Reuse Stage 4’s explicit vector choice: prefer NVD v3, otherwise non-NVD v3; then v3.1, highest base score, deterministic scorer/vector tie. This is a fixed implementation choice because the paper does not determine a multi-scorer selector. A later vector or unknown state takes effect only on its dated day. The CVSS baseline remains the existing CVSS-any base score across all release scorers/versions.\n- **EPSS component:** the score in that day’s file, with membership required. Every policy reads the schema-7 EPSS array. The nine allowed whole-file gaps use the latest earlier file. EPSS versions follow the archived daily files.\n- **Evidence component:** 1 from the earliest dated CISA ADP `poc`/`active` public commit, inthewild `exploit` or `exploitation` row (including CISA-attributed rows), dated Microsoft `Exploited:Yes`, or KEV `dateAdded`; otherwise **observed 0**. Project Zero is excluded. Source observations are read directly rather than using the label extension’s terminal-rejection-filtered columns: evidence can be visible before a later rejection. Future signal dates are never exposed to the policy.\n- **Variant Z:** $0.3E/10+0.4P+0.3X$, with each missing term zero-filled and no reweighting.\n- **Variant R:** the same available-term numerator divided by the sum of their original weights. If none is present it has no score, represented by -1, below every scored CVE including zero. The evidence indicator is always present under the task’s “otherwise 0” definition, so the empirical no-component category is zero; it is nevertheless tested. A zero indicator contributes its 0.3 weight to the R denominator.\n- **Ties:** newer NVD publication **day**, then ascending identifier, matching the existing daily replay. Full publication timestamps are not retained by this release.',
        'Primary text and supplied supplements were read locally; Equation (7) and the weight sentence were visually checked. Text extractions are [paper.txt](../../vulrg/paper.txt), [supplement.txt](../../vulrg/supplement.txt), and [supplement-original.txt](../../vulrg/supplement-original.txt). Source PDF hashes are recorded in [verification provenance](verification-provenance.json).',
        '## Replay, outcomes and inference',
        f"The verified schema-7 retrospective release `{metadata['release_manifest_sha256']}` contains 397,612 catalogue CVEs. Run continuously from **2021-04-14 to 2026-10-26**, starting with an empty primary-universe backlog. Publications and dated rejection/resumption gates are unchanged. Each policy has its own permanent remediation history. Daily capacity is half-even round(c × previous-28-day arrivals / 28), with pre-window days zero and no carryover. **c=0.15 is primary; 0.20 is sensitivity.** Every main comparison first spends capacity on known KEV, ordered by the original two-tier rule, then uses its own ordering. Bare controls are separate historical references without that prefix.",
        'Evaluation uses KEV listings within **60 days inclusive** of publication and only complete follow-up. The last eligible publication is **2026-08-27**; later publications still compete for daily capacity. Coverage counts addressable listings (strictly after publication) remediated strictly before KEV listing. Exposure is censored at publication +60 and averaged over all labelled CVEs, including non-addressable cases. Development is 2021–2023; holdout is 2024–2026, which is exploratory for this later-defined method. Yearly cohorts refer to publication year; no replay restarts at year boundaries.',
        'Intervals are percentile **95%** paired Monday–Sunday publication-week bootstrap, **10,000 draws**, seed **20261122**, using the existing replay bootstrap. Schedules are held fixed during resampling. Coverage uses addressable labels; exposure uses all labelled CVEs. Coverage contrasts use centered two-sided bootstrap p values and Holm across the **six predeclared comparisons** (Z and R each minus CVSS-any, EPSS and Two-tier) separately within each capacity/cohort. Capacity 0.20, yearly/development tables and all exposure results are descriptive sensitivities; no confirmatory claim or exposure hypothesis test is made. This adaptation’s family does not replace or modify the protocol’s three first-freeze contrasts.',
        '## Availability by year',
        'A component is counted before Z filling or R rescaling. Publication rows count each replay-window CVE once at its publication-day close, subject to the dated active-status gate. Decision rows count **eligible backlog CVE-days on positive-capacity days**, before the KEV prefix, separately by policy and capacity; repeated consideration of a CVE counts again. They include all eligible candidates whose ranking could affect that decision, rather than an arbitrary all-catalogue daily cross-product. Selected rows count actual remediations, including prefix seats, once per policy. Decision years are UTC calendar years, unlike outcome publication cohorts. Counts and all three/two/one/zero shares for the baselines as well as both variants are in [availability.csv](availability.csv).',
        'There are **245,585** replay-window catalogue publications; **245,480** are active at their publication-day close and enter the publication-availability denominator. The other **105** fail the dated status gate on that day. These exclusions do not remove later follow-up or backlog status handling from the replay. All **126** saved availability rows are independently reconciled.',
        '### Publication-day availability', availability_table(availability, 'publication'),
        '### Decision backlog availability', availability_table(availability, 'backlog_decision'),
        '### Actual selected-decision availability', availability_table(availability, 'selected_decision'),
        '## Pooled replay outcomes', outcome_table(outcomes, 'pooled'),
        'At c=0.15, Z pre-empts 102/400 (25.50%) and R 171/400 (42.75%), beside KEV-first CVSS 158/400 (39.50%), EPSS 83/400 (20.75%) and Two-tier 174/400 (43.50%). R exceeds EPSS by 22.00 pp [14.96, 29.15], Holm p=0.0006, but its differences from CVSS and Two-tier include zero. Z is lower than CVSS and Two-tier; its EPSS contrast includes zero at primary capacity. At c=0.20, R is 46.50% and Z 30.75%, beside Two-tier 48.75%; neither variant improves on Two-tier. On the 2024–2026 holdout, both variants are lower than CVSS and Two-tier at both capacities after Holm correction. Pooled R therefore does not establish an improvement over the existing severity-aware rules; the missing-input convention materially affects the ranking.',
        '## 2024–2026 holdout outcomes', outcome_table(outcomes, 'holdout'),
        '## Development outcomes', outcome_table(outcomes, 'development'),
        '## Paired coverage contrasts',
        'Pooled cohort:', contrast_table(contrasts, 'pooled'),
        'Holdout cohort:', contrast_table(contrasts, 'holdout'),
        '## Publication-year coverage'
    ]
    yearly_table = [
        '| Year | c | KEV-first CVSS % | KEV-first EPSS % | KEV-first Two-tier % | KEV-first Z % | KEV-first R % | Addressable |',
        '| --- | --- | --- | --- | --- | --- | --- | --- |'
    ]
    for year in range(2021, 2027):
        for capacity in ('0.15', '0.2'):
            by_policy = {}
            for row in outcomes:
                if row['cohort'] == str(year) and row['capacity'] == capacity:
                    by_policy[row['policy']] = row
            cells = []
            for policy in (*BASELINES, *VARIANTS):
                cells.append(interval(by_policy[policy], 'coverage', 'coverage_lower_95', 'coverage_upper_95'))
            yearly_table.append(f"| {year} | {capacity} | " + ' | '.join(cells) + f" | {by_policy['EPSS']['addressable']} |")
    sections.append('\n'.join(yearly_table))
    sections.extend([
        'Cells are coverage % [95% CI]. [outcomes.csv](outcomes.csv) retains every cohort’s eligible/labelled/addressable/pre-empted/censored counts, coverage and exposure intervals, including bare rules. [contrasts.csv](contrasts.csv) retains all 108 contrasts and adjusted p values. [schedules.npz](schedules.npz), [capacities.npz](capacities.npz) and [evidence_days.npy](evidence_days.npy) retain the exact decisions and input signal clocks.',
        '## Verification and limits',
        f"Complete test suite **{test_count} passing**. [Test log](../tests_after.log).",
        f"A separate direct-sort replay, importing none of the replay engine/policy/VulRG adapter code, rebuilt all **{checks['runs']} runs** and compared **{checks['catalogue_days_compared']:,} catalogue remediation-day entries**, with exact agreement. It also recalculated all **{checks['outcome_rows_recomputed']} outcome rows** using direct count/exposure formulas. This is separate implementation verification, not a claim of a blinded independent author. Source and output pins, capacity/availability reconciliation, bootstrap reproducibility, compilation and whitespace checks are recorded in [checks.json](checks.json), [verification-provenance.json](verification-provenance.json), and [validation.log](../validation.log).",
        'The archived inthewild evidence ends **2024-12-30**; absence afterward is an observed zero under the fixed rule, not proof of no code or exploitation. The source reader excludes 61 rows with invalid CVE identifiers, retained individually in [run.json](run.json), rather than guessing repairs. ADP `active` often copies or follows KEV timing; the sources are not independent. MSRC initial-date inference and unresolved status-change exclusions are inherited from the evidence stage; the supplied documents do not prove historical `Yes` visibility for every inferred initial flag. CVSS retains the protocol’s pre-2023-11-07 residual-vector-at-publication assumption and conservative unknowns before undo failures. Rejected records with no provable earlier public state remain excluded by the release. The paper does not supply dated continuous exploit/zero-day inputs or acquisitions, so its exact original EL and full graph evaluation remain undetermined. No available task item is left unexecuted; these limits prevent claiming an exact original-model reproduction.',
        '## Offline reproduction',
        'See the [reproduction commands](../REPORT.md) for the schema-7 inputs and replay flags.'
    ])
    (DESTINATION / 'REPORT.md').write_text('\n\n'.join(sections) + '\n')
    artifacts = {}
    for path in sorted(DESTINATION.iterdir()):
        if path.is_file() and path.name != 'artifacts.json':
            artifacts[path.name] = sha256_file(path)
    write_json(DESTINATION / 'artifacts.json', {'sha256': artifacts})


if __name__ == '__main__':
    main()

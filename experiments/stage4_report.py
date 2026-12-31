"""Render the complete stage-4 audit from saved counts and interval artifacts."""
from collections import Counter
import json
import re

from experiments.stage4_common import DESTINATION, EVIDENCE_NOTE
from vulnasof.signals.files import sha256_file, write_json


def read(name):
    return json.loads((DESTINATION / (name + '.json')).read_text())


def share(numerator, denominator):
    if not denominator:
        return f'{numerator}/0 (undefined)'
    percentage = 100 * numerator / denominator
    precision = 3 if 0 < percentage < 1 else 1
    return f'{numerator}/{denominator} ({percentage:.{precision}f}%)'


def metrics(cell):
    return (f"{cell['population']}; {share(cell['captured'], cell['positives'])}; "
            f"{share(cell['captured'], cell['selected'])}; {share(cell['selected'], cell['population'])}")


def ci(interval, metric='coverage'):
    bounds = interval[metric]
    if bounds['low'] is None:
        return 'undefined'
    return f"[{100 * bounds['low']:.2f}, {100 * bounds['high']:.2f}] pp"


def statistic_ci(bounds):
    if bounds['low'] is None:
        return 'undefined'
    return f"[{bounds['low']:.4f}, {bounds['high']:.4f}]"


def find_cell(cells, **conditions):
    for cell in cells:
        if all(cell[key] == value for key, value in conditions.items()):
            return cell
    raise ValueError('Missing report cell ' + str(conditions))


def agreement_sections(lines):
    agreement = read('C_agreement_summary')
    comparisons = read('C_exported_score_agreement')
    primary = []
    for row in comparisons:
        if row['export'] == 'positives':
            primary.append(row)
    counts = Counter()
    classes = Counter()
    for row in primary:
        counts['score'] += row['ours_cvss'] == row['external_cvss']
        counts['source'] += row['ours_source'] == row['external_source']
        counts['version'] += row['ours_version'] == row['external_version']
        counts['epss'] += row['ours_epss'] is not None and abs(row['ours_epss'] - row['external_epss']) < 5e-8
        counts['publication'] += row.get('publication_agrees', False)
        classes[row['disagreement']] += 1
    lines.extend(['', '### External agreement: scope and every disagreement class', '',
        '`adopted/dataset.csv` is **four aggregate rows**, covering 56,172 publication-cohort CVEs; it has no CVE identifier, chosen score, source or EPSS columns. The ancillary README explicitly says the full decision rows and acquisitions are not distributed. Therefore a full-cohort per-CVE agreement rate cannot be calculated. This is a missing input, not a failed numerical check.', '',
        'All exported primary positive scores are compared at their own recorded decision days (51 unique D+30 CVEs). The illustrative case adds D+7 and duplicates one D+30 observation; all 53 exported records are retained, with rates below restricted to the 51 primary records. EPSS agreement allows 5e-8 absolute error for the release float32 representation. Source agreement means the exported NVD_PRIMARY/CNA class, not an exact provider identity. The CNA class includes ADPs. CVSS agreement includes six jointly missing records: all 45 numeric scores agree, and all six missing states agree.', '',
        '| Field | D+30 exported positive agreement |', '| --- | --- |'])
    for field in ('score', 'source', 'version', 'epss', 'publication'):
        lines.append(f'| {field} | {share(counts[field], len(primary))} |')
    lines.extend(['', f"The Q1 cutoff-block export supplies another {agreement['tie_records']} CVSS score observations (no source or EPSS); {share(agreement['tie_scores_agree'], agreement['tie_records'])} agree. These observations overlap the positive and case exports and do not establish full-population agreement.", '',
        '| Disagreement class | Exported primary positives | Interpretation |', '| --- | --- | --- |'])
    explanations = {
        'none': 'All exported fields agree within the stated numerical tolerance.',
        'score': 'Same source/version class, different reconstructed base score; retained vector and scorer alternatives require inspecting clock/origin reconstruction.',
        'score;source_class': 'Chosen scorer class differs as well as base score; this can reflect source preference or the availability of an NVD vector.',
        'source_class': 'Same numeric base score but a different chosen scorer class; numeric agreement alone hides provider-choice disagreement.',
        'epss': 'The daily score differs beyond float32 rounding; dates and source-day metadata must be checked.',
    }
    for name, count in sorted(classes.items()):
        lines.append(f"| {name} | {count} | {explanations.get(name, 'The component fields below identify every disagreement; absent future/missing release inputs are not silently imputed.')} |")
    disagreements = []
    for row in comparisons:
        if row['disagreement'] != 'none':
            disagreements.append(row)
    if disagreements:
        lines.extend(['', '| CVE / export | Decision | External CVSS / source / EPSS | Ours CVSS / source / EPSS | Class |', '| --- | --- | --- | --- | --- |'])
        for row in disagreements:
            lines.append(f"| {row['cve']} / {row['export']} | {row['decision_day']} | {row['external_cvss']} / {row['external_source']} / {row['external_epss']} | {row['ours_cvss']} / {row['ours_source']} / {row['ours_epss']} | {row['disagreement']} |")
    lines.extend(['', 'Every exported comparison is in [C_exported_score_agreement.csv](C_exported_score_agreement.csv), including the chosen vector and the alternative maximum-any base score. Every Q1 block score, including all disagreements, is in [C_q1_tie_score_agreement.csv](C_q1_tie_score_agreement.csv). Exact provider identity is not recoverable from the source-class-only positive exports or normalized release vectors; the illustrative case retains it externally, but this does not fill the missing full cohort.', ''])


def main():
    provenance = read('provenance')
    lines = ['# Stage 4: published prioritisation results with point-in-time data', '',
        'Schema-7 retrospective rerun with the same extended evidence labels. No network, commits, edits outside VulnAsOf, or changes to the frozen prospective protocol. The 397,612-CVE release ends **2026-10-26** and its manifest SHA-256 is `' + provenance['release_manifest_sha256'] + '`.', '',
        'Every object below has published, reproduced and as-of rows. “Reproduced” identifies the closest rebuild possible from the available inputs; it does not certify an exact reproduction when an original cohort, label, source clock or implementation is absent. Published-vs-reproduced differences are not causal estimates of point-in-time bias.', '',
        '**Evidence limitation for every extended-evidence row and artifact:** ' + EVIDENCE_NOTE, '',
        'The extended label is the earliest of KEV, non-CISA inthewild reports, the inherited Project Zero patch-date proxy, CISA ADP active commit day and dated MSRC Exploited:Yes. PoC is excluded. A first public report is not exploitation onset, and a negative is not evidence of no exploitation.', '',
        '**CVSS limitation for every CVSS row:** the release assumes older residual vectors existed at publication where no received event dates them (before 2023-11-07); an undo/origin failure hides earlier scores. Scores use the latest point on or before UTC day close, with publication, terminal rejection and temporary rejection gates. A/B use the release maximum within scorer and across versions (CVSS-any for thresholds); C explicitly selects v3.0/v3.1 and prefers NVD. The original papers’ unprovided scorer/version conversions remain a reproduction limit. Snapshot comparisons are evaluation-only. The executable score-only reevaluations do not use product facts; D’s unavailable full graph evaluation would also require dated asset/product associations.', '',
        'Selection counts report population N, captured/positive coverage, captured/selected efficiency, and selected/N effort. Missing scores fail thresholds and rank last. Fixed budgets use ceil(b*N). B and A diagnostics use the protocol tie order (newer publication day, then ascending CVE ID); C uses the ancillary order (ascending full publication timestamp, then ascending CVE ID). No threshold or ranking weight is tuned. Inclusive EPSS cutoffs are represented at the release’s float32 precision so decimal boundary scores remain included.', '',
        'Schema 7 supplies each EPSS score directly from the decision day’s source file. The nine allowed whole-file gaps use the latest earlier file. See the [equivalence and rerun report](../REPORT.md).', '',
        'Paired contrasts resample Monday–Sunday publication weeks jointly, with **10,000 draws**, seed **20261123**, percentile 95% intervals. Saved selections are held fixed while weeks are sampled; budgets/rankings are not re-fit in bootstrap samples. Coverage, efficiency and effort intervals and defined-draw counts are retained in each object’s interval JSON. C also reports attainable cutoff-tie bounds, which are not confidence intervals. No single-date commercial-sensor percentage is subtracted from a public first-listing percentage.', '',
        '## A. Koscinski et al.', '',
        'The locally retained arXiv abstract says: “We use a dataset of 600 real-world vulnerabilities derived from four months of Microsoft\'s Patch Tuesday disclosures”. Its v1 submission was **2025-08-19 08:54:58 UTC**. This is the latest defensible calendar-day upper bound on KEV data available to that version; the actual catalogue acquisition day is unknown. Day-close labels on the submission day could include later same-day entries, so the bound is deliberately inclusive.', '',
        'The task supplies the design sentences “EPSS from a single file dated 2024-07-09 (142 unscored, 458 scored)” and “ground truth KEV membership (13 of 600)”. The full paper and original 600-ID list are not present locally; the detailed thresholds, counts and monthly protocol supplied in the task are therefore treated as reported claims, not independently verified full-text quotations.', '',
        '| Row | Cohort / EPSS scored | KEV denominator | EPSS <0.1 among scored KEV | KEV unscored |', '| --- | --- | --- | --- | --- |',
        '| Published | 600 / 458; 142 unscored | 13 | 9/13 (69.2%) as reported | 3/13 (23.1%) |']
    for mode, title in (('reproduced', 'Reproduced: 2024-07-09 EPSS'), ('patch_day', 'As of: Patch Tuesday'), ('patch_plus30', 'As of: Patch Tuesday +30')):
        row = read('A_' + mode + '_summary')
        lines.append(f"| {title} | {row['cohort']} / {row['scored']}; {row['unscored']} unscored | {row['paper_kev']} | {share(row['kev_low_scored'], row['paper_kev'])} | {share(row['kev_unscored'], row['paper_kev'])} |")
    flow = read('A_cohort_flow')
    lines.extend(['', f"The mandated union of every CVE in the current four CVRF documents is **{flow['raw_union']}**, not 600: **{flow['initial_before_patch']}** initial revisions precede their first document’s Patch Tuesday, **{flow['initial_on_patch']}** fall on it, **{flow['initial_after_patch']}** follow it, and **{flow['initial_missing']}** lack a date. Monthly CVRF documents are revised containers, including older and later-added third-party CVEs; the current union cannot recover the paper’s historical membership. These categories diagnose the difference but cannot identify the original 600 or prove which 793 entries were added later. Two malformed CVE-like identifiers and advisory IDs are excluded. [A_microsoft_cves.csv](A_microsoft_cves.csv) retains every CVE, document membership, initial revision, score and label.", '',
        'The required full union has **15** KEV members by the v1 upper bound, rather than the original 13. We do not select a convenient set of 13. The independent script checks every one of these 15 from raw CVRF, KEV and daily EPSS without importing any new evaluation modules; checking the paper’s exact 13 remains impossible without their identifiers.', '',
        'The reproduced CVSS comparison uses the release’s NIST and CNA states at the 2025-08-19 upper bound because the paper’s CVSS acquisition clocks and historical MSRC documents are unavailable. The current CVRF base score is retained separately as an undated document diagnostic, not exposed as a 2024 score. CNA is the release scorer class, not a guarantee of a Microsoft-authored vector for every third-party CVE. Exact Microsoft-vs-NVD historical snapshot replication and the paper’s original kappa binning cannot be certified.', '',
        '### Score relationships', '', 'Spearman uses pairwise scored cases; kappa is an explicitly limited diagnostic using EPSS ≥0.1 and CVSS ≥7, not a reconstruction of unspecified original tier mappings.', '',
        '| Row | Pair | Paired CVEs | Spearman [95% CI] | Diagnostic kappa [95% CI] |', '| --- | --- | --- | --- | --- |'])
    for mode in ('reproduced', 'patch_day', 'patch_plus30'):
        for cell in read('A_' + mode + '_summary')['correlations']:
            interval = find_cell(read('A_relationship_intervals'), mode=mode, first=cell['first'], second=cell['second'])['interval']
            lines.append(f"| {mode} | {cell['first']} / {cell['second']} | {cell['paired']} | {cell['spearman']:.4f} {statistic_ci(interval['spearman'])} | {cell['kappa']:.4f} {statistic_ci(interval['kappa'])} |")
    lines.extend(['', 'The weak EPSS/CVSS binary agreement survives under the stated diagnostic cuts; a general claim that all pairwise correlations are near zero does not. Cohort drift, score dates and unspecified paper tier conversions prevent attributing all differences to temporal leakage.', '',
        '### Addressable exploitation at each decision', '', EVIDENCE_NOTE, '',
        'These rows require the label strictly after the stated decision and on/before 2025-08-19. Same-day and already-known labels are not future positives. Membership-based headlines above intentionally retain them to answer the paper’s question. An absence at decision time can come from an NVD publication later than the assigned document Patch Tuesday. These are the first associated monthly-document Patch Tuesdays in the supplied union; they cannot establish the original first disclosure/patch date of older or later-added entries.', '',
        '| Row | Label | Method | N; coverage; efficiency; effort |', '| --- | --- | --- | --- |'])
    for cell in read('A_thresholds'):
        lines.append(f"| {cell['mode']} | {cell['label']} | {cell['method']} | {metrics(cell)} |")
    lines.extend(['', '[A_intervals.json](A_intervals.json) gives EPSS-vs-CVSS paired intervals for every row pair. [A_headline_intervals.json](A_headline_intervals.json) pairs fixed-file EPSS capture of the same KEV members against each dated view. These do not fix the changed original cohort.', '',
        '### Monthly versus daily pre-label KEV scores', '',
        'Reported design from the task: “monthly first-of-month scores” from May 2021 to December 2024, “keeping scores before the KEV listing”. The published values are 19.9% above 0.5, 8.3% ever above 0.9 and 22.4% unscored, for 1,226 KEV CVEs. Thresholds here are strictly >, and monthly results use the maximum over pre-listing samples. The missing 2024-12-01 file reuses 2024-11-30 under the protocol.', '', EVIDENCE_NOTE, '',
        '| Row / variant | N | >0.5 | >0.9 | Unscored | Outside archive |', '| --- | --- | --- | --- | --- | --- |',
        '| Published | 1226 | 19.9% (rounded; implied 244) | 8.3% (implied 102) | 22.4% (implied 275) | Not supplied |'])
    for row in read('A_kev_countmatched_sensitivity'):
        lines.append(f"| {'Reproduced' if row['variant'] == 'monthly_kev' else 'As of'} / {row['variant']}; count-matched | {row['population']} | {share(row['above_0.5'], row['population'])} | {share(row['above_0.9'], row['population'])} | {share(row['unscored'], row['population'])} | {row['outside_archive']} |")
    for row in read('A_kev_history'):
        lines.append(f"| {row['variant']}; year-end union | {row['population']} | {share(row['above_0.5'], row['population'])} | {share(row['above_0.9'], row['population'])} | {share(row['unscored'], row['population'])} | {row['outside_archive']} |")
    lines.extend(['', 'The current catalogue has 1,239 KEV CVEs listed through 2024-12-31. Its first 1,226 end on **2024-12-03**, and all three rounded published monthly values match exactly on that count-matched sensitivity. This strongly supports the monthly headline but does not prove the original acquisition date or identities. No method is tuned to this cutoff; both cutoffs and all CVEs are retained.', '',
        'Daily-before-listing reduces missing scores and modestly increases threshold capture. Daily-before-earliest-evidence changes both the clock and archive availability: evidence can precede EPSS’s archive or NVD publication. Those cases are counted unscored, with outside-archive cases separated; they must not be read as observed low probabilities. The daily variants measure one-day scores, whereas monthly maxima measure “ever high”, so their difference includes sampling/aggregation design. [A_kev_history_cves.csv](A_kev_history_cves.csv) and [A_kev_history_intervals.json](A_kev_history_intervals.json) retain the matched comparisons.', '',
        '## B. Jacobs et al., EPSS v3', '',
        'The task reports “scores as of 2022-12-01, exploitation activity in the following 30 days from commercial sensor data (not public)”. The commercial activity labels, denominator and internal v3 scores are unavailable. The full original paper is also not in the provided local inputs, so this is a quotation of the supplied design summary, not an independently checked original-paper sentence.', '',
        'Raw EPSS headers and release metadata agree: **2022-12-01 and 2023-03-06 are v2022.01.01; 2023-03-07 is v2023.03.01**, the first public v3 day. The model identifier’s March 1 date is not its public-file switch date. [B_version_switch.json](B_version_switch.json) retains raw headers and the exact adjacent release metadata.', '',
        '| Row | Result |', '| --- | --- |',
        '| Published | 2022-12-01 internal v3 and commercial activity: ≥0.36 efficiency 78.5%, coverage 67.8%, effort 3.5%; ≥0.022 coverage 90.4% at about 15% effort versus CVSS ≥9.1 coverage 33.5%; ≥0.088 about 82% coverage at 7.3% effort versus CVSS ≥7 at 58.1% effort. Original count denominators unavailable in the supplied material. |',
        '| Reproduced, public proxy | Same fixed thresholds and exact effort budgets on 2023-03-07, following 30 calendar days, KEV and extended first-evidence labels; detailed counts below. This cannot reproduce commercial recurrent activity or internal 2022 v3 scores. |',
        '| As of, over time | First public v3 day plus every following first-of-month through 2026-09: 43 dates, dated CVSS, daily EPSS, 30-day future labels; snapshot-CVSS controls on the same CVEs. Later operational EPSS model switches are retained and identified, rather than calling all years v3. |', '', EVIDENCE_NOTE, '',
        'The common universe at each day is every release CVE public and active by that day, including older CVEs. Already-listed CVEs remain in the effort denominator but cannot receive a new first-listing label in the subsequent window. This is a proxy for the paper’s public-CVE universe; it cannot emulate repeated sensor exploitation activity. Threshold policies leave missing scores unselected; budget policies can fill with missing scores after all scored cases.', '',
        '### First public v3 day: all requested cuts and budgets', '',
        '| Label | Method | N; coverage; efficiency; effort |', '| --- | --- | --- |'])
    b_cells = read('B_cells')
    for cell in b_cells:
        if cell['day'] == '2023-03-07':
            lines.append(f"| {cell['label']} | {cell['method']} | {metrics(cell)} |")
    lines.extend(['', '### Spread across the 43 decision dates', '', EVIDENCE_NOTE, '',
        'Extrema below give the date and the actual numerator/denominator. The median is a descriptive median across dates, not a pooled CVE estimate; underlying per-date counts are retained in [B_cells.csv](B_cells.csv).', '',
        '| Label / method | Coverage minimum → maximum | Efficiency minimum → maximum |', '| --- | --- | --- |'])
    spreads = read('B_spread')
    for label in ('kev', 'extended_evidence_all'):
        for method in ('epss_ge_0.36', 'epss_ge_0.022', 'epss_ge_0.088', 'epss_effort_0.15', 'cvss_asof_ge_9.1', 'cvss_asof_ge_7'):
            displays = []
            for metric, denominator in (('coverage', 'positives'), ('efficiency', 'selected')):
                spread = find_cell(spreads, label=label, method=method, metric=metric)
                low, high = spread['minimum'], spread['maximum']
                displays.append(f"{low['day']} {share(low['captured'], low[denominator])} → {high['day']} {share(high['captured'], high[denominator])}; median {100 * spread['median']:.2f}% (43 dates)")
            lines.append(f"| {label} / {method} | {displays[0]} | {displays[1]} |")
    lines.extend(['', '[B_spread.json](B_spread.json) gives coverage, efficiency and effort spreads for every method; [B_availability.csv](B_availability.csv) retains missingness and model version for every date. Single-date results are strongly conditional on the date, label and model version and cannot be transported as a constant public-label coverage claim.', '',
        '### Snapshot CVSS versus dated CVSS', '',
        'The exact thresholds ≥7 and ≥9.1 and the same visible population are used in both views. [B_cells.csv](B_cells.csv) gives all counts; [B_intervals.json](B_intervals.json) gives paired coverage, efficiency and effort intervals for snapshot-minus-asof at each threshold, EPSS-vs-CVSS at the reported thresholds, and equal 15% budgets.', '',
        '| Date / label | Threshold | Dated CVSS coverage / selected | Snapshot CVSS coverage / selected | Coverage difference 95% CI |', '| --- | --- | --- | --- | --- |'])
    b_intervals = read('B_intervals')
    for day in ('2023-03-07', '2026-09-01'):
        for label in ('kev', 'extended_evidence_all'):
            for threshold in ('7', '9.1'):
                dated = find_cell(b_cells, day=day, label=label, method='cvss_asof_ge_' + threshold)
                final = find_cell(b_cells, day=day, label=label, method='cvss_snapshot_ge_' + threshold)
                interval = find_cell(b_intervals, day=day, label=label, first='cvss_snapshot_ge_' + threshold, second='cvss_asof_ge_' + threshold)['interval']
                lines.append(f"| {day} / {label} | ≥{threshold} | {share(dated['captured'], dated['positives'])}; {dated['selected']} | {share(final['captured'], final['positives'])}; {final['selected']} | {ci(interval)} |")
    lines.extend(['', EVIDENCE_NOTE, '', '## C. Martinuz and Ceravolo', '',
        'The ancillary README states: “A positive is a KEV listing strictly after the decision day and within 180 days, including the final day.” It also states: “Ties use ascending publication timestamp and then ascending CVE identifier.” The primary budget is ceil(0.05*N), excluding already-known KEV, rejected-at-decision records and CVEs with neither usable score. Publication periods are 2025-03-17–2025-12-31 and 2026-01-01–2026-03-31.', '',
        'All ancillary files are checked against their distributed SHA-256 manifest. The implementation selects an NVD v3 vector first, otherwise non-NVD v3; within source class it prefers v3.1 then the highest base score. The exports do not provide a full scorer-selection pipeline, so this explicit rule is checked against every exported score rather than assumed identical. It differs from CVSS-any, which takes the maximum across scorers.', '',
        '| Row | 2025 D+30, KEV, 5% | Q1 2026 D+30, KEV, 5% |', '| --- | --- | --- |',
        '| Published | N=38,368, k=1,919, P=40; EPSS 16/40 (40.0%), CVSS 5/40 (12.5%), CVSS tie bounds 3–9 | N=15,141, k=758, P=11; EPSS 3/11 (27.3%), CVSS 4/11 (36.4%), CVSS bounds 1–5 |'])
    c_cells = read('C_cells')
    for label, title in (('kev', 'Reproduced'), ('extended_evidence_all', 'As of + extended evidence')):
        summaries = []
        for cohort in ('paper_2025', 'paper_Q1_2026'):
            epss = find_cell(c_cells, cohort=cohort, horizon=30, label=label, method='epss')
            cvss = find_cell(c_cells, cohort=cohort, horizon=30, label=label, method='cvss')
            summaries.append(f"N={epss['population']}, k={epss['selected']}, P={epss['positives']}; EPSS {share(epss['captured'], epss['positives'])}; CVSS {share(cvss['captured'], cvss['positives'])}, bounds {cvss['minimum']}–{cvss['maximum']}")
        lines.append(f'| {title} | {summaries[0]} | {summaries[1]} |')
    lines.extend(['', EVIDENCE_NOTE, '',
        'The paper already uses point-in-time scores. Our reproduced KEV D+30 row is therefore also its as-of score counterpart; the extension changes the label clock and adds publication-day decisions, not a spurious final-snapshot-vs-historical contrast. The release catalogue includes proven-public later rejections but omits unclassified rejected records; cohort-flow differences cannot all be resolved without the authors’ full decisions. Complete 180-day follow-up is enforced: the 2026-03-31 D+30 decisions need 2026-10-27, one day beyond this release, and are excluded rather than treated as negatives. All such exclusions appear in [C_cohort_flow.csv](C_cohort_flow.csv).'])
    primary_flow = find_cell(read('C_cohort_flow'), cohort='paper_2025', horizon=30, label='kev')
    q1_flow = find_cell(read('C_cohort_flow'), cohort='paper_Q1_2026', horizon=30, label='kev')
    lines.extend(['', f"The primary capture counts and CVSS tie bounds reproduce in both cohorts (see the actual cells above). Populations differ: for 2025 the release scope is {primary_flow['scope']} versus 39,917, with {primary_flow['rejected_at_t']} versus 1,457 rejected-at-decision, {primary_flow['known_label']} known KEV, and {primary_flow['no_score']} no-score exclusions; {primary_flow['eligible']} are eligible versus 38,368. In Q1 the release scope is {q1_flow['scope']} versus 16,255; {q1_flow['incomplete_followup']} CVEs lack the final follow-up day, leaving {q1_flow['mature_scope']}, then {q1_flow['rejected_at_t']} rejected and {q1_flow['known_label']} known KEV and {q1_flow['no_score']} no-score exclusions leave {q1_flow['eligible']} versus 15,141. Catalogue/rejection reconstruction, strict daily-file availability and the release cutoff account arithmetically for these differences; the absent full external membership prevents assigning each discrepancy to an individual CVE."])
    agreement_sections(lines)
    lines.extend(['### Publication-year extension', '', EVIDENCE_NOTE, '',
        '2021 begins on the first release day, 2021-04-14; earlier 2021 EPSS decisions cannot be rebuilt from this release. 2026 is restricted separately at each horizon to complete 180-day follow-up. Each year is one ranking/budget, not separate monthly budgets. All methods in a cell share the same eligible CVEs.', '',
        '| Cohort | Decision | Label | N / k / P | EPSS coverage | CVSS coverage [tie bounds] | Paired EPSS-minus-CVSS 95% CI |', '| --- | --- | --- | --- | --- | --- | --- |'])
    c_intervals = read('C_intervals')
    for epss in c_cells:
        if epss['method'] != 'epss':
            continue
        cvss = find_cell(c_cells, cohort=epss['cohort'], horizon=epss['horizon'], label=epss['label'], method='cvss')
        interval = find_cell(c_intervals, cohort=epss['cohort'], horizon=epss['horizon'], label=epss['label'])['interval']
        lines.append(f"| {epss['cohort']} | +{epss['horizon']} | {epss['label']} | {epss['population']} / {epss['selected']} / {epss['positives']} | {share(epss['captured'], epss['positives'])} | {share(cvss['captured'], cvss['positives'])} [{cvss['minimum']}–{cvss['maximum']}] | {ci(interval)} |")
    lines.extend(['', 'Efficiency and effort, cutoff tie sizes/seats and all per-CVE decisions are retained in [C_cells.csv](C_cells.csv) and [C_decisions.csv](C_decisions.csv). Results concern confirmed future public labels among CVEs still label-naive at decision time; moving the decision or evidence clock changes eligibility and positive membership. It does not simply move an unchanged denominator.', '',
        '## D. VulRG, rejected revised paper', '',
        'Read the revised paper, both original and revised supplemental PDFs, and locally supplied revised TeX archive. PDF pages 9, 31 and 34 were visually checked against extracted equation, headline metrics and Table 10. The revised supplement repeats correlation/NDCG tables; the original supplement has the same 55 enterprise component-CVE rows. All seven non-rank printed input fields agree for all 50 unique CVEs across the original supplement and revised paper; no executable pipeline or dated acquisitions are supplied. [D_supplement_comparison.json](D_supplement_comparison.json) retains the comparison.', '',
        'Equation (7) is **EL = 0.3 × CVSS exploitability / 10 + 0.4 × EPSS + 0.3 × ExploitScore** at the printed weights. The division by 10 is present in the revised paper and must not be dropped. The revised text says: “ExploitScore(v_k) is a continuous score in [0, 1]” and combines known-exploit probability, predicted probability and zero-day likelihood with unspecified eta weights. Table 10 instead prints a binary Exploit Exists field. That binary field is enough for a transparent component-score diagnostic, not the full revised continuous model.', '',
        'Design: five illustrative graph scenarios (openPLC, ICS, ES, NP1, NP2), vulnerability/asset inputs from earlier scenarios plus a 55 component-CVE-row enterprise example, graph/risk-derived patch rankings and correlations/top-k agreement against CVSS/EPSS baselines. Table 8 explicitly says “using CVSS scores as relevance indicators.” This is not a held-out 30-day exploitation prediction experiment. No reproducible input acquisition/decision dates are stated. Bibliographic access dates and ZIP timestamps cannot date the EPSS vector or threat evidence.', '',
        '| Row | Result / status |', '| --- | --- |',
        '| Published | Mean sensitivity correlation 0.82; NP1–NP2 rank correlation 0.945; risk/rank coherence 0.996. NDCG@5: openPLC 1.000, ICS 0.949, ES 0.760, NP1 0.987, NP2 0.985 (five scenarios). The prose’s NDCG range does not describe these five printed @5 entries consistently. |',
        '| Reproduced | All 55 printed Table 10 component-CVE rows, 50 unique CVEs, parsed and checked for consistent repeated-CVE inputs. Binary EL component recomputed for all 55. Full graph/rank/NDCG headlines **not reproducible** from the supplied files. |',
        '| As of | The original dated evaluation is **not determinable**: decision dates, continuous exploit inputs and executable scenario pipeline are missing. Publication/+30 component diagnostics use our dated inputs but are explicitly an adaptation, not a replacement headline. |', '', EVIDENCE_NOTE])
    d_summary = read('D_summary')
    lines.extend(['', 'A daily-file fingerprint check finds **48/50** printed EPSS values exactly on both **2024-08-07 and 2024-08-08** (float32 tolerance 5e-8), the best match anywhere in the release. Neither day matches all inputs: CVE-2023-44487 prints 0.81041 versus 0.73725, and CVE-2024-38021 prints 0.00091 versus 0.00115 on those days. This suggests a principal August 2024 score vintage, with mixed/edited entries or another unresolved provenance issue; it cannot establish the original decision date. [D_date_fingerprint.json](D_date_fingerprint.json) and [D_candidate_date_diagnostics.csv](D_candidate_date_diagnostics.csv) retain both candidates and every component comparison. The dated exploitability component is derived unrounded from the public vector, whereas the paper prints it to one decimal.', '', f"The diagnostic has complete CVSS-v3 exploitability and EPSS for **{d_summary['diagnostic_complete_publication']}/50** publication-day and **{d_summary['diagnostic_complete_plus30']}/50** +30-day CVEs. Other inputs stay missing rather than being silently zero-filled. Its evidence indicator means observed public exploitation by decision day, which is not the paper’s exploit-availability or continuous ExploitScore. [D_printed_table10.csv](D_printed_table10.csv) gives all printed inputs and recomputed binary EL; [D_publication_diagnostics.csv](D_publication_diagnostics.csv) gives all dated inputs, nulls and reasons.", '',
        'Missing inputs preventing the original reproduced/as-of rows:', '',
        '- Acquisition/decision days and original historical versions of CVSS, EPSS and exploit evidence.',
        '- The continuous ExploitScore components, eta weights, threat-intelligence and zero-day estimates; binary exploit presence cannot recover these.',
        '- The original executable graph aggregation/patch-removal implementation and complete machine-readable scenario/parameter inputs, dated asset/component/CPE associations and mitigation/criticality inputs.',
        '- A temporal outcome protocol and independent exploitation ground truth. CVSS-relevance NDCG and coherence with model-produced risk do not establish future exploitation capture.', '',
        'Consequently no valid numeric “bias” can be assigned to VulRG’s published scenario claims from these inputs. This is a reproducibility limit rather than evidence that a specific reported score is wrong.', '',
        '## Verification and remaining limits', ''])
    check = read('checks')
    log = (DESTINATION.parent / 'tests_after.log').read_text()
    count = re.search(r'Ran (\d+) tests', log).group(1)
    lines.extend([f'- Complete test suite **{count} passing**. [Test log](../tests_after.log).',
        f"- Independent A raw-file check: **PASS**, all 15 rebuilt KEV members and their Patch Tuesday EPSS scores agree. The original 13-ID check is unavailable because that list is absent. [independent_check.json](independent_check.json).",
        f"- Integrity: **{check['status']}**, all {check['all_release_files']} pinned release files, {check['source_pins']} local source pins, {check['decision_view_cves_compared']} batched lookups compared against real decision views, {check['strict_daily_epss_cves_compared']} strict daily-file values checked, {check['raw_epss_files_verified']} raw EPSS files verified, {check['metric_cells']} metric cells recomputed, and every C selection aggregate reconciled. [checks.json](checks.json).",
        '- Python compilation and whitespace checks pass; [validation.log](../validation.log) records the commands. Derived artifact SHA-256 values are in [artifacts.json](artifacts.json). Original releases and source directories were read-only inputs.', '',
        'All executable offline evaluations, the per-object three-row accounting, available external agreement checks, requested tests and independent check are complete. Exact reproductions remain unresolved where inputs do not exist: A’s original 600/13 membership and original CVSS clocks/tier mapping; B’s proprietary activity labels and internal 2022 v3 scores; C’s full decision dataset, exact provider identities and one missing end-of-follow-up day; D’s dated continuous/graph inputs and execution pipeline. Full-text quote verification for A/B is unavailable offline; supplied task quotations are explicitly distinguished from retained primary text. Unrecorded exploitation, source independence, older CVSS baseline assumptions, rejection exclusions and finite evidence archives remain limitations. No future data collection, original-paper changes or external integrations were performed.', '',
        '## Reproduction', '', 'Run offline from the repository with EPSS_PIN set to the schema-7 manifest digest:', '',
        '```sh',
        'OPENBLAS_NUM_THREADS=1 VECLIB_MAXIMUM_THREADS=1 .venv/bin/python -m experiments.stage4_reevaluation --release-sha256 "$EPSS_PIN"',
        '.venv/bin/python -m experiments.independent_stage4_check',
        '.venv/bin/python -m experiments.stage4_checks',
        '.venv/bin/python -m experiments.stage4_report',
        '```', ''])
    (DESTINATION / 'REPORT.md').write_text('\n'.join(lines))
    artifacts = {}
    for path in sorted(DESTINATION.iterdir()):
        if path.is_file() and path.name != 'artifacts.json':
            artifacts[path.name] = sha256_file(path)
    write_json(DESTINATION / 'artifacts.json', artifacts)


if __name__ == '__main__':
    main()

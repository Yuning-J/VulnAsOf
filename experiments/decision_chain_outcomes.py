"""Per-inventory outcomes, paired contrasts and descriptive distributions."""
from collections import defaultdict
from datetime import date

import numpy as np

from experiments.decision_chain_inputs import SEED
from vulnasof.evaluation.bootstrap import UndefinedCoverageResample, paired_interval
from vulnasof.evaluation.outcomes import per_cve_outcomes, summarize_outcomes

YEARS = (2024, 2025, 2026)
QUANTILES = (0.1, 0.25, 0.5, 0.75, 0.9)
QUANTILE_FIELDS = ('p10', 'q25', 'median', 'q75', 'p90')
CONTRASTS = (
    ('total', (-1, 0, 0, 1)),
    ('matching', (-1, 0, 1, 0)),
    ('ranking', (-1, 1, 0, 0)),
    ('interaction', (1, -1, -1, 1)),
)
TERMINAL_MATCHERS = ('either', 'terminal', 'snapshot')
TERMINAL_CONTRASTS = (
    ('field_timing_r_dated', (-1, 0, 1, 0, 0, 0)),
    ('oracle_gap_r_dated', (0, 0, -1, 0, 1, 0)),
    ('matching_r_dated', (-1, 0, 0, 0, 1, 0)),
    ('field_timing_r_snapshot', (0, -1, 0, 1, 0, 0)),
    ('oracle_gap_r_snapshot', (0, 0, 0, -1, 0, 1)),
    ('matching_r_snapshot', (0, -1, 0, 0, 0, 1)),
    ('total_overstatement', (-1, 0, 0, 1, 0, 0)),
)
FACTORIALS = (
    ('primary', 'either', 'Two-tier', 'primary'),
    ('capacity_30', 'either', 'Two-tier', 'capacity_30'),
    ('trusted', 'either', 'Two-tier', 'trusted'),
    ('nvd-cpe', 'nvd-cpe', 'Two-tier', 'matcher'),
    ('either+recovery', 'either+recovery', 'Two-tier', 'matcher'),
    ('CVSS-any', 'either', 'CVSS-any', 'ranking'),
    ('EPSS', 'either', 'EPSS', 'ranking'),
)


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def ticket_counts(run, cohort):
    """Partition tickets spent into truth-positive, other verifiable, and unknown."""
    spent = cohort & (run.remediation > 0)
    total = int(spent.sum())
    affected = int((spent & run.is_affected).sum())
    false = int((spent & run.is_verifiable & ~run.is_affected).sum())
    unverifiable = int((spent & ~run.is_verifiable).sum())
    if total != affected + false + unverifiable:
        raise ValueError('Ticket classification is not a partition')
    return {
        'tickets_used': total, 'tickets_affected': affected, 'tickets_false': false,
        'tickets_unverifiable': unverifiable, 'ticket_share_affected': ratio(affected, total),
        'ticket_share_false': ratio(false, total), 'ticket_share_unverifiable': ratio(unverifiable, total),
    }


def bootstrap(values, addressable, published):
    """Use the fixed publication-week interval when every draw has a denominator."""
    try:
        _, lower, upper, _ = paired_interval(values, addressable, published, 'coverage', 'week', 10000, SEED)
    except UndefinedCoverageResample:
        return None, None
    return lower, upper


def publication_cohorts(publications, cohort, *, yearly=True):
    """Return the overall cohort mask and, when requested, its publication-year masks."""
    cohorts = {'all': cohort}
    if not yearly:
        return cohorts
    for year in YEARS:
        start = date(year, 1, 1).toordinal()
        stop = date(year + 1, 1, 1).toordinal()
        cohorts[str(year)] = cohort & (publications >= start) & (publications < stop)
    return cohorts


def summarize_run(run, published, listings, last_day):
    """Return overall/year views and the label-aligned named bootstrap inputs."""
    publications = published[run.columns]
    labels = listings[run.columns]
    cves = per_cve_outcomes(run.remediation, labels, publications, last_day)
    cohorts = publication_cohorts(publications, np.ones(len(run.columns), dtype=bool))
    matching_misses = (run.entries == 0) | (run.entries >= labels)
    rows = []
    intervals = None
    if run.arm.scenario == 'primary' and not run.inventory.startswith('sampled_'):
        labelled = run.is_affected & cves.labelled
        intervals = (run.columns[labelled], publications[labelled], cves.addressable[labelled],
                     cves.preempted[labelled].astype(np.int8))
    for cohort, belongs_to_year in cohorts.items():
        affected = belongs_to_year & run.is_affected
        summary = summarize_outcomes(cves, affected)
        uncovered = affected & cves.addressable & ~cves.preempted
        matching = int((uncovered & matching_misses).sum())
        ranking = int(uncovered.sum()) - matching
        tickets = ticket_counts(run, belongs_to_year)
        capacity = int(run.tickets.sum()) if cohort == 'all' else None
        lower, upper = None, None
        if intervals is not None and cohort == 'all' and summary['addressable']:
            _, label_publications, addressable, preempted = intervals
            lower, upper = bootstrap(preempted, addressable, label_publications)
        rows.append({'inventory': run.inventory, 'scenario': run.arm.scenario, 'arm': run.arm.name,
                     'matcher': run.arm.matcher, 'ranking': run.arm.policy, 'score_clock': run.arm.clock,
                     'capacity': run.arm.capacity_pct / 100, 'publication_year': cohort,
                     'truly_affected': int(affected.sum()), **summary,
                     'coverage_lower_95': lower, 'coverage_upper_95': upper,
                     'uncovered': matching + ranking, 'matching_miss': matching, 'ranking_or_capacity_miss': ranking,
                     'matching_miss_share': ratio(matching, matching + ranking),
                     'ranking_or_capacity_miss_share': ratio(ranking, matching + ranking),
                     'tickets_offered': capacity, **tickets,
                     'ticket_utilization': ratio(tickets['tickets_used'], capacity) if capacity is not None else None})
    return rows, intervals


def factorial_arms(matcher, policy, scenario):
    """Resolve matching sensitivity snapshot references to the identical core arms."""
    actors = []
    for matching in (matcher, 'snapshot'):
        for clock in ('dated', 'snapshot'):
            matching_scenario = 'primary' if scenario == 'matcher' and matching == 'snapshot' else scenario
            actors.append((matching_scenario, f'{matching}/{policy}/{clock}'))
    return actors


def combine_contrast(values, coefficients):
    return sum(value * coefficient for value, coefficient in zip(values, coefficients, strict=True))


def contrast_rows(inventory, factorial, cohort, paired, labelled, effects):
    """Compute exact count contrasts and intervals on aligned label vectors."""
    addressable = paired[0]['addressable']
    if any(row['addressable'] != addressable for row in paired):
        raise ValueError('Paired arms have different denominators')
    counts = []
    for row in paired:
        counts.append(row['preempted'])
    if labelled is not None:
        for arm_labels in labelled[1:]:
            for left, right in zip(labelled[0][:3], arm_labels[:3], strict=True):
                if not np.array_equal(left, right):
                    raise ValueError('Named interval labels differ across paired arms')
        publications, is_addressable = labelled[0][1:3]
        hits = []
        for arm_labels in labelled:
            hits.append(arm_labels[3])
    for effect, coefficients in effects:
        difference = combine_contrast(counts, coefficients)
        lower, upper = None, None
        if labelled is not None:
            lower, upper = bootstrap(combine_contrast(hits, coefficients), is_addressable, publications)
        yield {'inventory': inventory, 'factorial': factorial, 'publication_year': cohort,
               'effect': effect, 'addressable': addressable, 'difference_cves': difference,
               'difference': ratio(difference, addressable), 'lower_95': lower, 'upper_95': upper}


def collect_contrasts(rows, named, factorials=FACTORIALS):
    """Pair arm outcomes within inventory and year using exact count differences."""
    outcomes = defaultdict(dict)
    for row in rows:
        key = (row['inventory'], row['publication_year'])
        outcomes[key][(row['scenario'], row['arm'])] = row
    contrasts = []
    for (inventory, cohort), arm_rows in outcomes.items():
        for factorial, matcher, policy, scenario in factorials:
            keys = factorial_arms(matcher, policy, scenario)
            paired = list(map(arm_rows.__getitem__, keys))
            labelled = None
            if factorial == 'primary' and cohort == 'all' and paired[0]['addressable'] and inventory in named:
                labelled = []
                for _, arm in keys:
                    labelled.append(named[inventory][arm])
            contrasts.extend(contrast_rows(inventory, factorial, cohort, paired, labelled, CONTRASTS))
    return contrasts


def collect_terminal_contrasts(rows, named):
    """Pair the six core and terminal cells, then verify the matching identities."""
    outcomes = defaultdict(dict)
    for row in rows:
        outcomes[row['inventory']][row['arm']] = row
    contrasts = []
    for inventory, arm_rows in outcomes.items():
        paired = []
        labelled = [] if inventory in named else None
        for matcher in TERMINAL_MATCHERS:
            for clock in ('dated', 'snapshot'):
                arm = f'{matcher}/Two-tier/{clock}'
                paired.append(arm_rows[arm])
                if labelled is not None:
                    labelled.append(named[inventory][arm])
        inventory_contrasts = list(contrast_rows(inventory, 'terminal_matcher', 'all', paired, labelled,
                                                TERMINAL_CONTRASTS))
        counts = {}
        for row in inventory_contrasts:
            counts[row['effect']] = row['difference_cves']
        for clock in ('dated', 'snapshot'):
            if counts[f'field_timing_r_{clock}'] + counts[f'oracle_gap_r_{clock}'] != counts[f'matching_r_{clock}']:
                raise ValueError(f'Matching decomposition does not add up for {inventory}, {clock}')
        contrasts.extend(inventory_contrasts)
    return contrasts


def describe_distribution(values):
    """Return equally weighted linear percentiles for a defined inventory metric."""
    if not values:
        return dict.fromkeys(QUANTILE_FIELDS)
    return dict(zip(QUANTILE_FIELDS, map(float, np.quantile(values, QUANTILES)), strict=True))


def sample_distributions(rows, group_fields, metrics):
    """Aggregate across eligible sampled inventories without pooling CVEs."""
    groups = defaultdict(list)
    for row in rows:
        if row['inventory'].startswith('sampled_'):
            key = []
            for field in group_fields:
                key.append(row[field])
            groups[tuple(key)].append(row)
    descriptions = []
    for group, inventories in groups.items():
        with_kev = sum(bool(row['addressable']) for row in inventories)
        for metric in metrics:
            values = []
            for row in inventories:
                if row['addressable'] and row[metric] is not None:
                    values.append(row[metric])
            description = {**dict(zip(group_fields, group, strict=True)),
                           'metric': metric, 'inventories_with_addressable': with_kev,
                           'inventories_without_addressable': len(inventories) - with_kev,
                           'inventories_with_metric': len(values), **describe_distribution(values)}
            if metric == 'difference':
                signs = np.sign(values)
                for value, label in ((1, 'positive'), (0, 'zero'), (-1, 'negative')):
                    count = int((signs == value).sum())
                    description[label] = count
                    description[label + '_share'] = ratio(count, len(values))
            descriptions.append(description)
    return descriptions

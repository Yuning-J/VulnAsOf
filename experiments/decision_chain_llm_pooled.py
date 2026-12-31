"""Pool addressable KEV pairs across sampled inventories in the model replay."""
from collections import Counter, defaultdict
import csv
import subprocess
import sys

import numpy as np

from experiments import decision_chain_llm as chain
from experiments.decision_chain_executable_inference import (
    DRAW_COUNT, bootstrap_pair_counts, percentile_interval, week_counts,
)
from experiments.decision_chain_inputs import (
    FIRST, INVENTORY_COUNT, LAST, RELEASE_PIN, SEED, cohort_columns, inventory_index,
    load_matching_inputs, project_truth,
)
from experiments.decision_chain_matching import first_inventory_alerts
from experiments.decision_chain_outcomes import summarize_run
from experiments.decision_chain_replay import build_runs, replay
from experiments.decision_chain_robustness_inference import summarize_family
from vulnasof.evaluation.outcomes import per_cve_outcomes
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.signals.reader import SignalReader


OUTPUT = chain.ROOT / 'decision_chain_llm_pooled_v1'
QWEN38 = 'Qwen3.8-27B'
QWEN4 = 'Qwen4-35B-A3B-FP8'
ARCHIVES = {QWEN38: chain.DEFAULT_DESTINATION, QWEN4: chain.ROOT / 'decision_chain_llm_qwen4_v1'}
FIELDS = ('addressable', 'preempted', 'matching_miss', 'ranking_or_capacity_miss',
          'tickets_used', 'tickets_false', 'tickets_unverifiable')


def frozen_selections():
    """Apply the same parser to the common kit, reused inputs and repeat subset."""
    chain.verify_kit()
    chain.verify_replies()
    _, reused, archived, _ = chain.load_reuse_rows()
    supplement, _ = chain.verify_supplement(chain.ROOT / 'chain_llm_replies_supplement_v1', set(reused))
    identifiers = set()
    for record in chain.read_kit_records():
        identifiers.add(record['cve_id'])
    if identifiers.intersection(reused):
        raise ValueError('Duplicate CVEs across kit and reused inputs')
    for model, suffix, extra in ((QWEN38, '', archived), (QWEN4, '_qwen4', supplement)):
        main = chain.REPLIES_ROOT / ('replies_main' + suffix) / 'outputs.jsonl'
        replies = chain.load_reply_map(main, identifiers)
        selections = {}
        statuses = Counter()
        chain.parse_records(chain.read_kit_records(), replies, selections, statuses)
        chain.parse_records(reused.values(), extra, selections, statuses)
        repeat = chain.REPLIES_ROOT / ('replies_repeat' + suffix) / 'outputs.jsonl'
        repeated = {}
        repeat_status = Counter()
        subset = chain.parse_records(chain.read_repeat_records(), chain.load_reply_map(repeat, identifiers),
                                     repeated, repeat_status)
        agreement = sum(selections.get(key) == repeated.get(key) for key in subset)
        yield model, selections, {'main': dict(statuses), 'repeat': dict(repeat_status),
                                  'repeat_agreement': agreement, 'repeat_size': len(subset)}


def replay_sample():
    """Recover pair identities and publication weeks missing from the inventory CSVs."""
    inventories = chain.read_json(chain.ROOT / 'decision_chain/inventories.json')['sampled']
    if len(inventories) != INVENTORY_COUNT:
        raise ValueError('Unexpected inventory count')
    for archive in ARCHIVES.values():
        if chain.read_json(archive / 'inventories.json')['sampled'] != inventories:
            raise ValueError(f'Inventory sample differs in {archive}')

    reader = SignalReader(chain.ROOT / 'epss/release', RELEASE_PIN)
    stage2 = chain.ROOT / 'stage2'
    columns = cohort_columns(reader)
    owners = inventory_index(inventories)
    records, dictionary, _, _ = load_matching_inputs(reader, stage2)
    truth, verifiable = project_truth(stage2 / 'final_truth.jsonl', columns, owners)
    rules = first_inventory_alerts(records, columns, dictionary, None, owners, LAST)['either']
    groups = defaultdict(list)
    runs = []
    parse = {}
    for model, selections, status in frozen_selections():
        parse[model] = status
        admitted = chain.inventory_model_alerts(reader, selections, columns, owners, inventories)
        union = {}
        for name in inventories:
            union[name] = chain.union_entries(rules[name], admitted[name])
        alerts = {'either': rules, 'either+llm': union, 'llm': admitted}
        # The two models share the same dated reference queues at each capacity.
        matchers = chain.MATCHERS if model == QWEN38 else chain.MATCHERS[1:]
        arms = chain.make_arms('pooled', matchers, chain.CAPACITIES)
        batch = build_runs(inventories, truth, verifiable, None, alerts, reader, FIRST, LAST, arms)
        runs.extend(batch)
        for run in batch:
            groups[model, run.arm.capacity_pct].append(run)
            if run.arm.matcher == 'either':
                groups[QWEN4, run.arm.capacity_pct].append(run)
    chain.assert_truth_budget_schedules(runs)
    replay(reader, runs, FIRST, LAST, chain.AGE_DAYS, chain.SEVERITY)
    return reader, sorted(inventories), groups, parse


def pooled_summary(denominators, numerators, names):
    """Divide paired, signed counts by the addressable total within each draw."""
    summary = summarize_family(denominators, numerators, names)
    pairs = int(denominators.sum())
    if not pairs:
        raise ValueError('Pooled coverage requires addressable pairs')
    # Each call starts from the same seed, pairing both stages across all columns.
    sizes = bootstrap_pair_counts(denominators)
    if np.any(sizes == 0):
        raise ValueError('Bootstrap draw has no addressable pairs')
    for index, name in enumerate(names):
        cells = numerators[:, index, :]
        count = int(cells.sum())
        interval = percentile_interval(bootstrap_pair_counts(cells) / sizes)
        summary['metrics'][name].update(count=count, pooled=count / pairs, interval_95=interval)
    return {**summary, 'addressable_pairs': pairs, 'publication_weeks': denominators.shape[1]}


def archived_counts(model, capacity, arm):
    """Read each sampled inventory once, excluding named and year-specific rows."""
    if capacity == 30 and model == QWEN4 and arm.matcher != 'either':
        return None
    scenario = 'primary' if model == QWEN38 else 'llm4'
    if capacity == 30:
        scenario = 'capacity_30'
    name = f'{scenario}__{arm.matcher}__{arm.policy.replace("-", "_")}__capacity_{capacity}.csv'
    rows = {}
    with (ARCHIVES[model] / 'outcomes' / name).open(newline='') as handle:
        for row in csv.DictReader(handle):
            inventory = row['inventory']
            if row['publication_year'] != 'all' or not inventory.startswith('sampled_'):
                continue
            if inventory in rows or row['arm'] != arm.name:
                raise ValueError(f'Unexpected row in {name} for {inventory}')
            rows[inventory] = row
    return rows


def checked_counts(model, capacity, runs, reader):
    """Verify replay totals per inventory and track which matching misses remain uncovered."""
    counts = defaultdict(Counter)
    archived = {}
    misses = defaultdict(set)
    queued = defaultdict(set)
    for run in runs:
        arm = run.arm.name
        if arm not in archived:
            archived[arm] = archived_counts(model, capacity, run.arm)
        rows, _ = summarize_run(run, reader.catalog['published'], reader.listings, LAST)
        overall = rows[0]
        if archived[arm] is not None:
            expected = archived[arm].pop(run.inventory)
            for field in FIELDS:
                if overall[field] != int(expected[field]):
                    raise ValueError(f'{model} {capacity}% {arm} {run.inventory} differs on {field}')
        for field in FIELDS:
            counts[arm][field] += overall[field]
        labels = reader.listings[run.columns]
        published = reader.catalog['published'][run.columns]
        outcomes = per_cve_outcomes(run.remediation, labels, published, LAST)
        uncovered = run.is_affected & outcomes.addressable & ~outcomes.preempted
        early = (run.entries > 0) & (run.entries < labels)
        for column in run.columns[uncovered & ~early]:
            misses[arm].add((run.inventory, column))
        for column in run.columns[uncovered & early]:
            queued[arm].add((run.inventory, column))
    if any(archived.values()):
        raise ValueError('Unpaired inventory in archived outcomes')
    for cost in chain.aggregate_costs(chain.run_cost_rows(runs, reader)):
        arm = f"{cost['matcher']}/{cost['policy']}/dated"
        baseline = f"either/{cost['policy']}/dated"
        counts[arm].update({'matching_to_ranking': len(misses[baseline] & queued[arm]),
                            'displaced': cost['displaced_kev_from_either'],
                            'newly_covered': cost['newly_covered_kev_vs_either'],
                            'outside_truth': cost['tickets_to_not_affected']})
        change = counts[arm]['newly_covered'] - counts[arm]['displaced']
        if counts[arm]['preempted'] != counts[baseline]['preempted'] + change:
            raise ValueError(f'Inconsistent paired coverage for {arm}')
    return counts


def check_primary_counts(model, counts):
    """Check the supplied 15% pooled totals in matcher-major, policy-minor order."""
    expected = {QWEN38: (703, 1221, 690, 1275, 516, 1093), QWEN4: (703, 1221, 692, 1273, 616, 1181)}
    matching = {'either': 2730, 'either+llm': 2388 if model == QWEN38 else 2370}
    hits = []
    for matcher in chain.MATCHERS:
        for policy in chain.POLICIES:
            row = counts[f'{matcher}/{policy}/dated']
            if row['addressable'] != 6261 or (matcher in matching and row['matching_miss'] != matching[matcher]):
                raise ValueError(f'Unexpected denominator or matching misses for {model} {matcher} {policy}: {row}')
            hits.append(row['preempted'])
    if tuple(hits) != expected[model]:
        raise ValueError(f'Unexpected pooled coverage counts for {model}: {hits}')


def summarize_group(model, capacity, runs, reader, inventories):
    """Align the six arms and both changes in the policy difference within each week."""
    counts = checked_counts(model, capacity, runs, reader)
    if capacity == 15:
        check_primary_counts(model, counts)
    arms = []
    for matcher in chain.MATCHERS:
        for policy in chain.POLICIES:
            arms.append(f'{matcher}/{policy}/dated')
    indicators = chain.make_indicators(runs, reader, 'pooled', set(inventories))
    denominators, covered = week_counts(indicators, 'pooled', inventories, arms)
    names, coefficients = chain.contrast_coefficients()
    names[-1] = 'either+llm-minus-either/Two-tier-minus-CVSS-any'
    names.append('llm-minus-either/Two-tier-minus-CVSS-any')
    coefficients = np.vstack((coefficients, coefficients[1] - coefficients[3]))
    numerators = np.concatenate((covered, coefficients @ covered), axis=1)
    summary = pooled_summary(denominators, numerators, arms + names)
    for arm in arms:
        metric = summary['metrics'][arm]
        if metric['count'] != counts[arm]['preempted'] or summary['addressable_pairs'] != counts[arm]['addressable']:
            raise ValueError(f'Weekly counts differ from pooled totals for {arm}')
        metric.update(counts[arm])
        metric['share_outside_truth'] = metric['outside_truth'] / metric['tickets_used']
    return {'model': model, 'capacity_pct': capacity, **summary}


def report(summary):
    lines = [
        '# Publication-day selection under a fixed ticket budget', '',
        'At 15% with Two-tier, adding Qwen3.8-27B to the dated rules left 142 inventories tied. '
        'The pre-specified paired median and its 95% interval were both zero. '
        'We added pooled coverage after seeing this degenerate result. '
        'The pooled analysis is exploratory.', '',
        'Each addressable KEV CVE–inventory pair counts once across the 200 sampled inventories. '
        'Coverage is the share remediated strictly before listing. Named inventories and yearly '
        'subtotal rows are excluded. Median and sign counts weight inventories equally.', '',
        f'Paired 95% percentile intervals use {DRAW_COUNT:,} two-stage draws (seed {SEED}). '
        'Each draw resamples inventories and independently resamples Monday-based publication '
        'weeks shared by all inventories and arms. Each pooled contrast divides the signed '
        'count by the addressable total in that draw. The policy contrast subtracts the '
        'CVSS-any change from the Two-tier change.', '',
        'The archived CSVs lack pair identities and publication weeks. The dated replay used '
        'the verified frozen replies and the original tickets, with no model calls. Counts '
        'agree by inventory with the archived overall rows. The Qwen4 model arms at 30% '
        'were absent from the archives and use the same replay at the larger budget.', '',
        'The reference is the dated matcher (`either`). The union (`either+llm`) uses the earlier '
        'admission. The model alone (`llm`) uses publication-day selections. Only truly affected '
        'CVEs increase the ticket allowance. Outside tickets include unverifiable matches. '
        'Lost and gained pairs are covered only by the reference or only by the indicated arm, '
        'respectively, under the same policy. Match to rank counts reference matching misses '
        'admitted before listing but still uncovered.', '',
        'All pooled change intervals include zero. At 15% the model alone covers fewer pairs '
        'than the rules under both rankings. At 30% this holds for CVSS-any, while both models '
        'alone cover more pairs under Two-tier. CVSS-any has higher pooled coverage in every arm.', '',
        'Invalid, truncated and missing replies select nothing.', '',
    ]
    for model, status in summary['parse_status'].items():
        lines.append(f"- {model} selected the same product set on {status['repeat_agreement']:,} "
                     f"of {status['repeat_size']:,} repeats.")
    for group in summary['groups']:
        lines.extend((
            '', f"## {group['model']} at {group['capacity_pct']}%", '',
            f"{group['addressable_pairs']:,} addressable pairs in {group['publication_weeks']} publication weeks.", '',
            '| Matcher / policy | Covered | Median % | Pooled % | Matching misses | Ranking or capacity misses | '
            'Match to rank | Outside / spent | Outside % | Lost | Gained |',
            '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|',
        ))
        contrasts = []
        for name, row in group['metrics'].items():
            if 'preempted' in row:
                lines.append(f"| {name.removesuffix('/dated')} | {row['count']:,} | {row['median'] * 100:.2f} | "
                             f"{row['pooled'] * 100:.2f} | {row['matching_miss']:,} | {row['ranking_or_capacity_miss']:,} | "
                             f"{row['matching_to_ranking']:,} | {row['outside_truth']:,} / {row['tickets_used']:,} | "
                             f"{row['share_outside_truth'] * 100:.2f} | {row['displaced']} | {row['newly_covered']} |")
            else:
                lower, upper = row['interval_95']
                contrasts.append(f"| {name} | {row['count']:+} | {row['median'] * 100:+.2f} | "
                                 f"{row['positive']} / {row['zero']} / {row['negative']} | {row['pooled'] * 100:+.2f} | "
                                 f"[{lower * 100:+.2f}, {upper * 100:+.2f}] |")
        lines.extend(('', '| Contrast | Pairs | Median pp | Positive / zero / negative | Pooled pp | 95% interval pp |',
                      '|---|---:|---:|---:|---:|---:|', *contrasts))
    lines.extend(('', 'Run `python -m experiments.decision_chain_llm_pooled` from the repository root. '
                  'See `tests_after.log` for the full unit suite.', ''))
    return '\n'.join(lines)


def analyze(reader, inventories, groups, parse):
    results = []
    for capacity in chain.CAPACITIES:
        for model in ARCHIVES:
            results.append(summarize_group(model, capacity, groups[model, capacity], reader, inventories))
    digests = {}
    for archive in ARCHIVES.values():
        for path in (archive / 'inputs.json', archive / 'inventories.json', *sorted(archive.glob('outcomes/*.csv'))):
            if not path.name.startswith('repeat__'):
                digests[str(path)] = sha256_file(path)
    return {'design': {'sampled_inventories': len(inventories), 'draws': DRAW_COUNT, 'seed': SEED,
                       'method': 'two-stage inventory and shared publication-week bootstrap',
                       'pooled_statistic': 'exploratory, added after the degenerate paired median'},
            'input_digests': digests, 'parse_status': parse, 'groups': results}


def write_results(summary):
    OUTPUT.mkdir()
    write_json(OUTPUT / 'summary.json', summary)
    (OUTPUT / 'REPORT.md').write_text(report(summary))
    with (OUTPUT / 'tests_after.log').open('w') as log:
        subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests'],
                       stdout=log, stderr=subprocess.STDOUT, check=True)


def main():
    if OUTPUT.exists():
        raise FileExistsError(f'Refusing to run because output already exists: {OUTPUT}')
    write_results(analyze(*replay_sample()))


if __name__ == '__main__':
    main()

"""Replay publication-day model selections under the fixed ticket budget."""
import argparse
import csv
import gzip
import hashlib
import json
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path
import time

import numpy as np

from experiments.decision_chain_executable_inference import summarize_intervals, week_counts
from experiments.decision_chain_inputs import FIRST, LAST, PUBLICATION_LAST, cohort_columns, inventory_index, verify_file
from experiments.decision_chain_outcomes import summarize_run
from experiments.decision_chain_prepare import prepare
from experiments.decision_chain_replay import Arm, build_runs, eligible_snapshot_entries, replay
from experiments.chain_llm_kit import inventory_touching
from experiments.extraction.run_extraction import iter_jsonl
from experiments.stage3_evaluate_replies import classify_reply
from vulnasof.evaluation.outcomes import per_cve_outcomes
from vulnasof.signals.files import sha256_file, write_csv, write_json


ROOT = Path('results')
DEFAULT_DESTINATION = ROOT / 'decision_chain_llm_v1'
KIT_ROOT = ROOT / 'chain_llm_kit_v1'
REPLIES_ROOT = ROOT / 'chain_llm_replies_v1'
STAGE3_ROOT = ROOT / 'stage3'
KIT_RECORDS = 79667
REUSE_RECORDS = 8414
REPEAT_RECORDS = 1000
POLICIES = ('Two-tier', 'CVSS-any')
MATCHERS = ('either', 'either+llm', 'llm')
CAPACITIES = (15, 30)
DRAW_COUNT = 10000
AGE_DAYS = 3
SEVERITY = 9.0


def read_json(path):
    return json.loads(path.read_text())


def verify_checksum_manifest(directory):
    """Verify every path recorded in a local SHA256SUMS file."""
    sums_path = directory / 'SHA256SUMS'
    sums_digest = sha256_file(sums_path)
    verified = {'SHA256SUMS': sums_digest}
    for line in sums_path.read_text().splitlines():
        fields = line.split(maxsplit=1)
        if len(fields) != 2:
            raise ValueError(f'Invalid checksum row in {sums_path}: {line}')
        expected, filename = fields
        filename = filename.lstrip('*')
        relative = Path(filename)
        if relative.is_absolute() or '..' in relative.parts:
            raise ValueError(f'Invalid checksum path in {sums_path}: {filename}')
        verified[relative.as_posix()] = verify_file(directory / relative, expected)
    return verified


def verify_kit():
    """Verify the frozen kit manifest and every top-level kit digest."""
    digests = verify_checksum_manifest(KIT_ROOT)
    manifest_path = KIT_ROOT / 'kit/manifest.json'
    manifest = read_json(manifest_path)
    for name, details in manifest['files'].items():
        path = KIT_ROOT / 'kit' / name
        if path.stat().st_size != details['bytes']:
            raise ValueError(f'Kit file size mismatch: {path}')
        digest = verify_file(path, details['sha256'])
        if digests.get('kit/' + name) != digest:
            raise ValueError(f'Kit checksum manifest differs: {path}')
    if manifest['counts']['records'] != KIT_RECORDS:
        raise ValueError('Unexpected decision-chain kit record count')
    return manifest, digests


def verify_replies():
    """Verify the frozen reply set and retain each checked digest."""
    digests = verify_checksum_manifest(REPLIES_ROOT)
    for required in ('replies_main/outputs.jsonl', 'replies_repeat/outputs.jsonl',
                     'replies_main_qwen4/outputs.jsonl', 'replies_repeat_qwen4/outputs.jsonl',
                     'RUN_INFO_qwen38.md', 'RUN_INFO_qwen4.md'):
        if required not in digests:
            raise ValueError(f'Reply checksum manifest lacks {required}')
    digests['SOURCE.txt'] = sha256_file(REPLIES_ROOT / 'SOURCE.txt')
    return digests


def load_reuse_rows():
    """Recheck every reuse digest against the original Stage 3 kit line."""
    reuse_path = KIT_ROOT / 'reuse.csv'
    reuse_digest = sha256_file(reuse_path)
    reuse_rows = {}
    with reuse_path.open(newline='') as handle:
        for row in csv.DictReader(handle):
            identifier = row['cve']
            if identifier in reuse_rows:
                raise ValueError(f'Duplicate reuse key: {identifier}')
            if row['reply_source'] != 'results/stage3/model_run/product_results/replies_main/outputs.jsonl':
                raise ValueError(f'Unexpected reuse reply source for {identifier}')
            reuse_rows[identifier] = row
    if len(reuse_rows) != REUSE_RECORDS:
        raise ValueError('Unexpected reuse record count')

    stage3_manifest_path = STAGE3_ROOT / 'llm_kit/manifest.json'
    stage3_manifest = read_json(stage3_manifest_path)
    stage3_inputs = STAGE3_ROOT / 'llm_kit/inputs.jsonl.gz'
    stage3_inputs_digest = verify_file(stage3_inputs, stage3_manifest['files']['inputs.jsonl.gz']['sha256'])
    found = {}
    with gzip.open(stage3_inputs, 'rb') as handle:
        for line in handle:
            record = json.loads(line)
            identifier = record['cve_id']
            if identifier not in reuse_rows:
                continue
            if identifier in found:
                raise ValueError(f'Duplicate Stage 3 kit key: {identifier}')
            input_digest = hashlib.sha256(line.removesuffix(b'\n')).hexdigest()
            if input_digest != reuse_rows[identifier]['input_sha256']:
                raise ValueError(f'Stage 3 reuse input digest mismatch: {identifier}')
            found[identifier] = record
    if found.keys() != reuse_rows.keys():
        missing = sorted(reuse_rows.keys() - found.keys())
        raise ValueError(f'Stage 3 kit is missing reuse records: {missing[:5]}')

    run_manifest_path = STAGE3_ROOT / 'model_run/product_results/replies_main/run_manifest.json'
    stage3_product_digests = verify_checksum_manifest(STAGE3_ROOT / 'model_run/product_results')
    run_manifest = read_json(run_manifest_path)
    stage3_reply_path = STAGE3_ROOT / 'model_run/product_results/replies_main/outputs.jsonl'
    stage3_reply_digest = verify_file(stage3_reply_path, run_manifest['outputs_sha256'])
    reuse_replies = {}
    for reply in iter_jsonl(stage3_reply_path):
        identifier = reply['cve_id']
        if identifier not in reuse_rows:
            continue
        if identifier in reuse_replies:
            raise ValueError(f'Duplicate Stage 3 reused reply: {identifier}')
        reuse_replies[identifier] = reply
    digests = {
        'results/chain_llm_kit_v1/reuse.csv': reuse_digest,
        'results/stage3/llm_kit/manifest.json': sha256_file(stage3_manifest_path),
        'results/stage3/llm_kit/inputs.jsonl.gz': stage3_inputs_digest,
        'results/stage3/model_run/product_results/replies_main/run_manifest.json': sha256_file(run_manifest_path),
        'results/stage3/model_run/product_results/replies_main/outputs.jsonl': stage3_reply_digest,
    }
    for name, digest in stage3_product_digests.items():
        digests['results/stage3/model_run/product_results/' + name] = digest
    return reuse_rows, found, reuse_replies, digests


def load_reply_map(path, allowed_ids):
    """Read unique replies and reject any key outside the supplied input set."""
    replies = {}
    for reply in iter_jsonl(path):
        identifier = reply['cve_id']
        if identifier not in allowed_ids:
            raise ValueError(f'Foreign reply key: {identifier}')
        if identifier in replies:
            raise ValueError(f'Duplicate reply key: {identifier}')
        replies[identifier] = reply
    return replies


def parse_model_selection(reply, supplied_input):
    """Apply the frozen strict parser and return only selected product triples."""
    prediction, status, error = classify_reply(reply, supplied_input, False)
    if status != 'valid':
        return set(), status, error
    return set(prediction.products), status, error


def parse_records(records, replies, selections, statuses):
    """Parse a stream of frozen inputs and count missing or invalid replies."""
    seen = set()
    for record in records:
        identifier = record['cve_id']
        if identifier in seen:
            raise ValueError(f'Duplicate input key: {identifier}')
        seen.add(identifier)
        products, status, _ = parse_model_selection(replies.get(identifier), record['model_input'])
        statuses[status] += 1
        if products:
            selections[identifier] = products
    if replies.keys() - seen:
        raise ValueError('A reply key did not have a supplied input record')
    return seen


def read_kit_records():
    """Stream the publication-day kit while retaining only its identifiers."""
    identifiers = set()
    with gzip.open(KIT_ROOT / 'kit/inputs.jsonl.gz', 'rt') as handle:
        for line in handle:
            record = json.loads(line)
            identifier = record['cve_id']
            if identifier in identifiers:
                raise ValueError(f'Duplicate decision-chain kit input: {identifier}')
            identifiers.add(identifier)
            yield record
    if len(identifiers) != KIT_RECORDS:
        raise ValueError(f'Unexpected decision-chain kit count: {len(identifiers)}')


def read_repeat_records():
    """Stream the fixed repeat subset and retain its identifier set."""
    identifiers = set()
    with gzip.open(KIT_ROOT / 'kit/inputs_repeat.jsonl.gz', 'rt') as handle:
        for line in handle:
            record = json.loads(line)
            identifier = record['cve_id']
            if identifier in identifiers:
                raise ValueError(f'Duplicate repeat kit input: {identifier}')
            identifiers.add(identifier)
            yield record
    if len(identifiers) != REPEAT_RECORDS:
        raise ValueError(f'Unexpected repeat kit count: {len(identifiers)}')


def verify_supplement(path, reuse_ids):
    """Verify a complete Qwen4 reply supplement for every reused CVE."""
    if not path.is_dir():
        raise FileNotFoundError(f'Qwen4 supplement directory does not exist: {path}')
    digests = verify_checksum_manifest(path)
    reply_path = path / 'replies_main_qwen4/outputs.jsonl'
    if 'replies_main_qwen4/outputs.jsonl' not in digests:
        raise ValueError('Qwen4 supplement checksum manifest lacks replies_main_qwen4/outputs.jsonl')
    replies = load_reply_map(reply_path, reuse_ids)
    if replies.keys() != reuse_ids:
        missing = sorted(reuse_ids - replies.keys())
        raise ValueError(f'Qwen4 supplement lacks replies for reused CVEs: {missing[:5]}')
    return replies, digests


def inventory_model_alerts(reader, selections, columns, owners, inventories):
    """Map selected triples to inventories and apply publication-day status gating."""
    matched = defaultdict(dict)
    inventory_products = {}
    for inventory, products in inventories.items():
        inventory_products[inventory] = set(map(tuple, products))
    publications = reader.catalog['published']
    for identifier, products in selections.items():
        if identifier not in columns:
            continue
        column = columns[identifier]
        day = int(publications[column])
        touching_inventories = set()
        for product in products:
            for inventory in owners.get(tuple(product), ()):
                touching_inventories.add(inventory)
        for inventory in touching_inventories:
            if inventory_touching(products, inventory_products[inventory]):
                matched[inventory][column] = day
    admitted = {}
    for inventory in inventories:
        admitted[inventory] = eligible_snapshot_entries(reader, matched.get(inventory, {}))
    return admitted


def union_entries(rule_entries, model_entries):
    """Keep the earlier admission day for each rule or model candidate."""
    combined = dict(rule_entries)
    for column, day in model_entries.items():
        combined[column] = min(day, combined.get(column, day))
    return combined


def model_selection_counts(selections, admitted, column_ids, rule_alerts):
    """Count selected, admitted and rule-new CVEs using distinct identifiers."""
    admitted_ids = set()
    rule_new_ids = set()
    for inventory, entries in admitted.items():
        for column, day in entries.items():
            identifier = column_ids.get(column)
            if identifier is None:
                raise ValueError(f'Model admission column is outside the cohort: {column}')
            admitted_ids.add(identifier)
            rule_day = rule_alerts[inventory].get(column)
            if rule_day is None or rule_day > day:
                rule_new_ids.add(identifier)
    return {
        'selected_cves': len(selections),
        'admitted_to_at_least_one_inventory': len(admitted_ids),
        'admitted_without_rule_on_that_day': len(rule_new_ids),
    }


def make_arms(scenario, matchers, capacities):
    """Build dated Two-tier and CVSS-any arms for one replay scenario."""
    arms = []
    for capacity in capacities:
        for matcher in matchers:
            for policy in POLICIES:
                arm_scenario = scenario
                if capacity == 30 and scenario == 'primary':
                    arm_scenario = 'capacity_30'
                arms.append(Arm(arm_scenario, matcher, policy, 'dated', capacity))
    return arms


def replay_group(reader, inventories, truth, verifiable, trusted, alerts, destination, arms):
    """Replay one complete arm group and write primary-schema outcome CSVs."""
    runs = build_runs(inventories, truth, verifiable, trusted, alerts, reader, FIRST, LAST, arms=arms)
    replay(reader, runs, FIRST, LAST, AGE_DAYS, SEVERITY)
    outcomes = defaultdict(list)
    for run in runs:
        rows, _ = summarize_run(run, reader.catalog['published'], reader.listings, LAST)
        key = (run.arm.scenario, run.arm.matcher, run.arm.policy, run.arm.capacity_pct)
        outcomes[key].extend(rows)
    for key, rows in outcomes.items():
        scenario, matcher, policy, capacity = key
        name = f'{scenario}__{matcher}__{policy.replace("-", "_")}__capacity_{capacity}.csv'
        write_csv(destination / 'outcomes' / name, list(rows[0]), map(dict.values, rows))
    return runs


def assert_truth_budget_schedules(runs):
    """Require identical truth-based ticket arrays for matchers and policies."""
    schedules = {}
    for run in runs:
        key = (run.arm.scenario, run.inventory, run.arm.capacity_pct)
        schedule = run.tickets
        if key in schedules and not np.array_equal(schedules[key], schedule):
            raise ValueError(f'Ticket schedule changed across arms: {key}')
        schedules[key] = schedule.copy()


def arm_preemptions(run, reader):
    """Return truly affected KEV identifiers fixed before replay close."""
    publications = reader.catalog['published'][run.columns]
    labels = reader.listings[run.columns]
    outcomes = per_cve_outcomes(run.remediation, labels, publications, LAST)
    selected = run.is_affected & outcomes.preempted
    identifiers = set()
    for index in np.flatnonzero(selected):
        identifiers.add(str(reader.catalog['identifiers'][run.columns[index]]))
    return identifiers


def run_cost_rows(runs, reader):
    """Measure tickets outside inventory truth and paired KEV displacement."""
    indexed = {}
    preempted = {}
    for run in runs:
        key = (run.arm.scenario, run.arm.capacity_pct, run.inventory, run.arm.matcher, run.arm.policy)
        indexed[key] = run
        preempted[key] = arm_preemptions(run, reader)
    rows = []
    for key, run in indexed.items():
        scenario, capacity, inventory, matcher, policy = key
        spent = int(np.count_nonzero(run.remediation > 0))
        affected_spent = int(np.count_nonzero((run.remediation > 0) & run.is_affected))
        not_affected = spent - affected_spent
        displaced = 0
        newly_covered = 0
        if matcher != 'either':
            baseline_key = (scenario, capacity, inventory, 'either', policy)
            baseline = preempted[baseline_key]
            current = preempted[key]
            displaced = len(baseline - current)
            newly_covered = len(current - baseline)
        rows.append({
            'scenario': scenario, 'inventory': inventory, 'matcher': matcher, 'policy': policy,
            'capacity_pct': capacity, 'tickets_spent': spent, 'tickets_to_not_affected': not_affected,
            'share_to_not_affected': not_affected / spent if spent else None,
            'displaced_kev_from_either': displaced, 'newly_covered_kev_vs_either': newly_covered,
        })
    return rows


def aggregate_costs(rows):
    """Pool ticket counts and paired KEV outcomes for each reported arm."""
    grouped = defaultdict(list)
    for row in rows:
        key = (row['scenario'], row['matcher'], row['policy'], row['capacity_pct'])
        grouped[key].append(row)
    summaries = []
    for key, values in grouped.items():
        scenario, matcher, policy, capacity = key
        spent = sum(row['tickets_spent'] for row in values)
        not_affected = sum(row['tickets_to_not_affected'] for row in values)
        summaries.append({
            'scenario': scenario, 'matcher': matcher, 'policy': policy, 'capacity_pct': capacity,
            'inventories': len(values), 'tickets_spent': spent,
            'tickets_to_not_affected': not_affected,
            'share_to_not_affected': not_affected / spent if spent else None,
            'displaced_kev_from_either': sum(row['displaced_kev_from_either'] for row in values),
            'newly_covered_kev_vs_either': sum(row['newly_covered_kev_vs_either'] for row in values),
        })
    return summaries


def make_indicators(runs, reader, scenario, sampled_names):
    """Align addressable KEV coverage by inventory, arm and publication week."""
    indicators = {}
    for run in runs:
        if run.arm.scenario != scenario or run.inventory not in sampled_names:
            continue
        publications = reader.catalog['published'][run.columns]
        labels = reader.listings[run.columns]
        outcomes = per_cve_outcomes(run.remediation, labels, publications, LAST)
        addressable = run.is_affected & outcomes.addressable
        cells = {}
        for index in np.flatnonzero(addressable):
            column = int(run.columns[index])
            identifier = str(reader.catalog['identifiers'][column])
            publication = int(publications[index])
            week = (publication - 1) // 7
            year = date.fromordinal(publication).year
            cells[identifier] = (week, year, int(outcomes.preempted[index]))
        indicators[(scenario, run.inventory, run.arm.name)] = cells
    return indicators


def contrast_coefficients():
    """Return paired model and policy contrasts in the six-arm order."""
    names = []
    coefficients = []
    for policy_index, policy in enumerate(POLICIES):
        either_index = policy_index
        union_index = 2 + policy_index
        llm_index = 4 + policy_index
        primary = [0, 0, 0, 0, 0, 0]
        primary[either_index] = -1
        primary[union_index] = 1
        names.append(f'either+llm-minus-either/{policy}')
        coefficients.append(primary)

        secondary = [0, 0, 0, 0, 0, 0]
        secondary[either_index] = -1
        secondary[llm_index] = 1
        names.append(f'llm-minus-either/{policy}')
        coefficients.append(secondary)
    names.append('policy-difference-change/Two-tier-minus-CVSS-any')
    coefficients.append([-1, 1, 1, -1, 0, 0])
    return names, np.asarray(coefficients, dtype=np.int64)


def summarize_contrasts(runs, reader, scenario, sampled_names, *, family=None):
    """Use the repository's paired two-stage inventory and week interval."""
    if family is None:
        family = scenario
    indicators = make_indicators(runs, reader, scenario, set(sampled_names))
    arms = []
    for matcher in MATCHERS:
        for policy in POLICIES:
            arms.append(f'{matcher}/{policy}/dated')
    denominators, covered = week_counts(indicators, family, sampled_names, arms)
    names, coefficients = contrast_coefficients()
    numerators = np.zeros((len(sampled_names), len(names), denominators.shape[1]), dtype=np.int64)
    for contrast_index, coefficient_row in enumerate(coefficients):
        for arm_index, coefficient in enumerate(coefficient_row):
            if coefficient:
                numerators[:, contrast_index] += coefficient * covered[:, arm_index]
    summary, _ = summarize_intervals(denominators, numerators, names)
    return summary


def summarize_repeat_change(primary_runs, repeat_runs, reader, sampled_names):
    """Pair repeat-subset primary effects against the corresponding main replies."""
    primary_indicators = make_indicators(primary_runs, reader, 'primary', set(sampled_names))
    repeat_indicators = make_indicators(repeat_runs, reader, 'repeat', set(sampled_names))
    arms = []
    for matcher in MATCHERS:
        for policy in POLICIES:
            arms.append(f'{matcher}/{policy}/dated')
    primary_denominators, primary_covered = week_counts(primary_indicators, 'primary', sampled_names, arms)
    repeat_denominators, repeat_covered = week_counts(repeat_indicators, 'repeat', sampled_names, arms)
    if not np.array_equal(primary_denominators, repeat_denominators):
        raise ValueError('Repeat and main addressable KEV denominators differ')
    primary_change = primary_covered[:, 2] - primary_covered[:, 0]
    repeat_change = repeat_covered[:, 2] - repeat_covered[:, 0]
    numerators = (repeat_change - primary_change)[:, None, :]
    summary, _ = summarize_intervals(primary_denominators, numerators,
                                     ['repeat-change-in-either+llm-minus-either/Two-tier'])
    return summary


def format_contrast_summary(summary):
    """Render paired effects and intervals as compact percentage-point text."""
    formatted = []
    for name, metric in summary['metrics'].items():
        interval = metric['interval_95']
        formatted.append(f"{name} {metric['median'] * 100:+.2f} pp "
                         f"[{interval[0] * 100:+.2f}, {interval[1] * 100:+.2f}]")
    return '; '.join(formatted)


def report_summary(summary, destination):
    """Write reproducible design, inference and ticket-cost notes."""
    rows = summary['contrasts']['primary']['metrics']
    sensitivities = summary['sensitivities']
    costs = summary['false_match_cost']
    lines = [
        '# Publication-day model selections in the budgeted decision-chain replay', '',
        '## Inputs and digests', '',
        'All frozen input manifests were verified before use. The 8,414 reuse input hashes were checked against the exact Stage 3 kit records.', '',
        '| Input | SHA-256 |', '|---|---|',
    ]
    for name, digest in sorted(summary['input_digests'].items()):
        lines.append(f'| `{name}` | `{digest}` |')
    lines.extend((
        '', '## Fixed design', '',
        '- A model selection enters on the CVE publication day through the same publication and rejection gate as `eligible_snapshot_entries`. If both a rule and model select a CVE, the earlier admission day is used.',
        '- `either+llm` unions the primary dated `either` matcher with Qwen3.8-27B; `llm` uses Qwen3.8-27B selections alone. `either` is the reference.',
        '- Two-tier and CVSS-any use dated scores and the primary replay KEV-first prefix. Capacity is 15%; ticket schedules are truth-based and identical across matchers within an inventory.',
        '- The replay uses the same 200 sampled and three named inventories, truth, and verifiable sets as the primary replay. CVE publications run from 2024-01-01 through 2026-08-27; outcomes run through 2026-10-26.',
        '- Primary coverage is before KEV listing. Family intervals resample inventories and Monday-based publication weeks using the existing 10,000-draw paired method.',
        '- The ticket allowance counts truly affected publications only. Invalid, missing, request-error, and truncated replies select nothing.',
        f"- Reply source recorded in `SOURCE.txt`: {summary['reply_source']}",
        '', '## Model selections entering the replay', '',
        '| Model | Selected CVEs | Admitted to an inventory | Admitted without a rule on that day |',
        '|---|---:|---:|---:|',
    ))
    for model, values in summary['model_selection_counts'].items():
        if values is None:
            lines.append(f'| {model} | pending | pending | pending |')
        else:
            lines.append(f"| {model} | {values['selected_cves']:,} | {values['admitted_to_at_least_one_inventory']:,} | {values['admitted_without_rule_on_that_day']:,} |")
    lines.extend(('', '## Primary and secondary paired contrasts', '',
                  'Values are median sampled-inventory percentage-point differences; intervals are paired 95% publication-week intervals.', '',
                  '| Contrast | Median pp | 95% interval pp | Positive / zero / negative inventories |',
                  '|---|---:|---:|---:|'))
    for name, metric in rows.items():
        interval = metric['interval_95']
        lines.append(f"| {name} | {metric['median'] * 100:+.2f} | [{interval[0] * 100:+.2f}, {interval[1] * 100:+.2f}] | {metric['positive']} / {metric['zero']} / {metric['negative']} |")
    lines.extend(('', '## False-match cost', '',
                  'Ticket shares count every ticket spent on a CVE outside the inventory truth, including unverifiable CVEs. Displaced and newly covered counts are paired against `either` across the 203 inventory queues.', '',
                  '| Scenario / matcher / policy / capacity | Spent | Tickets outside truth | Share outside truth | Displaced KEV | Newly covered KEV |',
                  '|---|---:|---:|---:|---:|---:|'))
    for row in costs:
        label = f"{row['scenario']} / {row['matcher']} / {row['policy']} / {row['capacity_pct']}%"
        share = 'n/a' if row['share_to_not_affected'] is None else f"{row['share_to_not_affected'] * 100:.2f}%"
        lines.append(f"| {label} | {row['tickets_spent']:,} | {row['tickets_to_not_affected']:,} | {share} | {row['displaced_kev_from_either']:,} | {row['newly_covered_kev_vs_either']:,} |")
    lines.extend(('', '## Sensitivities', '',
                  '| Sensitivity | Result |', '|---|---|'))
    for label, result in sensitivities.items():
        if isinstance(result, dict) and 'metrics' in result:
            result = format_contrast_summary(result)
        lines.append(f'| {label} | {result} |')
    lines.extend(('', '## Reply parse status', '', '| Model / reply set | Status counts |', '|---|---|'))
    for label, statuses in summary['parse_status'].items():
        formatted = ', '.join(f'{status}: {count:,}' for status, count in sorted(statuses.items()))
        lines.append(f'| {label} | {formatted} |')
    lines.extend(('', '## Runtime and tests', '',
                  f"- Runtime: {summary['runtime_seconds']:.1f} seconds.",
                  f"- Full unit suite before changes: {summary['tests_before']} tests passed.",
                  f"- Full unit suite after changes: {summary['tests_after'] if summary['tests_after'] is not None else 'not yet recorded'} tests passed; see `tests_after.log`.",
                  '- Qwen4-35B-A3B-FP8 is pending until `results/chain_llm_replies_supplement_v1/replies_main_qwen4/outputs.jsonl` covers all 8,414 reused CVEs and passes its `SHA256SUMS` check. Run it with `--qwen4-supplement results/chain_llm_replies_supplement_v1 --output results/decision_chain_llm_qwen4_v1`.',
                  ''))
    (destination / 'REPORT.md').write_text('\n'.join(lines))


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=DEFAULT_DESTINATION)
    parser.add_argument('--qwen4-supplement', type=Path)
    parser.add_argument('--finalize-tests', action='store_true')
    return parser.parse_args()


def finalize_tests(destination):
    """Record the completed full-suite test count and refresh the report."""
    summary_path = destination / 'summary.json'
    summary = read_json(summary_path)
    test_log = (destination / 'tests_after.log').read_text()
    summary['reply_source'] = read_json(destination / 'inputs.json')['reply_source']
    marker = 'Ran '
    start = test_log.rfind(marker)
    if start < 0:
        raise ValueError('tests_after.log does not contain the unittest summary')
    count_text = test_log[start + len(marker):].split(' tests', 1)[0]
    summary['tests_after'] = int(count_text)
    summary['design']['publication_first_date'] = date.fromordinal(FIRST).isoformat()
    summary['design']['publication_last_date'] = date.fromordinal(PUBLICATION_LAST).isoformat()
    summary['design']['replay_last_date'] = date.fromordinal(LAST).isoformat()
    summary['design']['bootstrap'] = f'two-stage inventory and publication-week bootstrap, {DRAW_COUNT} draws, seed 20261123'
    write_json(summary_path, summary)
    report_summary(summary, destination)


def main():
    started = time.perf_counter()
    args = parse_args()
    destination = args.output
    if args.finalize_tests:
        finalize_tests(destination)
        return
    if destination.exists():
        raise FileExistsError(f'Refusing to run because output already exists: {destination}')
    if not destination.is_relative_to(ROOT):
        raise ValueError('Output directory must be inside results/')

    kit_manifest, kit_digests = verify_kit()
    reply_digests = verify_replies()
    reuse_rows, reuse_inputs, reuse_replies, stage3_digests = load_reuse_rows()
    input_ids = set()
    with gzip.open(KIT_ROOT / 'kit/inputs.jsonl.gz', 'rt') as handle:
        for line in handle:
            record = json.loads(line)
            input_ids.add(record['cve_id'])
    if input_ids & reuse_inputs.keys():
        raise ValueError('New kit and reuse inputs have duplicate identifiers')
    if args.qwen4_supplement is None:
        supplement_replies = None
        supplement_digests = {}
    else:
        supplement_replies, supplement_digests = verify_supplement(args.qwen4_supplement, set(reuse_rows))

    qwen38_replies = load_reply_map(REPLIES_ROOT / 'replies_main/outputs.jsonl', input_ids)
    repeat_ids = set()
    with gzip.open(KIT_ROOT / 'kit/inputs_repeat.jsonl.gz', 'rt') as handle:
        for line in handle:
            repeat_ids.add(json.loads(line)['cve_id'])
    if not repeat_ids <= input_ids:
        raise ValueError('Repeat subset is not contained in the main kit')
    qwen38_repeat_replies = load_reply_map(REPLIES_ROOT / 'replies_repeat/outputs.jsonl', repeat_ids)
    qwen4_main_replies = load_reply_map(REPLIES_ROOT / 'replies_main_qwen4/outputs.jsonl', input_ids)
    qwen4_replies = dict(qwen4_main_replies)
    qwen4_repeat_replies = load_reply_map(REPLIES_ROOT / 'replies_repeat_qwen4/outputs.jsonl', repeat_ids)
    if supplement_replies is not None:
        qwen4_replies.update(supplement_replies)

    destination.mkdir(parents=True)
    (destination / 'outcomes').mkdir()
    source_text = (REPLIES_ROOT / 'SOURCE.txt').read_text()
    all_digests = {}
    for label, values in (('results/chain_llm_kit_v1', kit_digests),
                          ('results/chain_llm_replies_v1', reply_digests),
                          ('qwen4_supplement', supplement_digests), ('stage3_reuse', stage3_digests)):
        for name, digest in values.items():
            all_digests[label + '/' + name] = digest

    selections = {}
    qwen38_statuses = Counter()
    kit_seen = parse_records(read_kit_records(), qwen38_replies, selections, qwen38_statuses)
    if kit_seen != input_ids:
        raise ValueError('Kit identifiers changed between validation and parsing')
    for identifier, record in reuse_inputs.items():
        prediction, status, _ = classify_reply(reuse_replies.get(identifier), record['model_input'],
                                               record.get('source_unknown', False))
        qwen38_statuses[status] += 1
        if status == 'valid' and prediction.products:
            selections[identifier] = set(prediction.products)
    if set(reuse_replies) - set(reuse_rows):
        raise ValueError('A Stage 3 reply key was not present in reuse.csv')

    repeat_selections = dict(selections)
    for identifier in repeat_ids:
        repeat_selections.pop(identifier, None)
    repeat_statuses = Counter()
    parse_records(read_repeat_records(), qwen38_repeat_replies, repeat_selections, repeat_statuses)

    qwen4_selections = {}
    qwen4_statuses = Counter()
    for record in read_kit_records():
        identifier = record['cve_id']
        prediction, status, _ = classify_reply(qwen4_main_replies.get(identifier), record['model_input'],
                                               record.get('source_unknown', False))
        qwen4_statuses[status] += 1
        if status == 'valid' and prediction.products:
            qwen4_selections[identifier] = set(prediction.products)
    qwen4_repeat_statuses = Counter()
    qwen4_repeat_selections = {}
    for record in read_repeat_records():
        identifier = record['cve_id']
        prediction, status, _ = classify_reply(qwen4_repeat_replies.get(identifier), record['model_input'],
                                               record.get('source_unknown', False))
        qwen4_repeat_statuses[status] += 1
        if status == 'valid' and prediction.products:
            qwen4_repeat_selections[identifier] = set(prediction.products)
    if supplement_replies is not None:
        for identifier, record in reuse_inputs.items():
            prediction, status, _ = classify_reply(qwen4_replies.get(identifier), record['model_input'],
                                                   record.get('source_unknown', False))
            qwen4_statuses[status] += 1
            if status == 'valid' and prediction.products:
                qwen4_selections[identifier] = set(prediction.products)
    else:
        qwen4_selections = None

    reader, inventories, truth, verifiable, trusted, alerts = prepare(
        ROOT / 'epss/release', ROOT / 'stage2', ROOT / 'stage3', destination)
    owners = inventory_index(inventories)
    columns = cohort_columns(reader)
    expected_inventory_path = ROOT / 'decision_chain/inventories.json'
    expected_inventory = read_json(expected_inventory_path)
    prepared_inventory = read_json(destination / 'inventories.json')
    same_sampled = prepared_inventory['sampled'] == expected_inventory['sampled']
    same_named = prepared_inventory['named'] == expected_inventory['named']
    if not same_sampled or not same_named:
        raise ValueError('Prepared inventories differ from the primary decision-chain draws')
    rule_alerts = alerts['either']
    column_ids = {}
    for identifier, column in columns.items():
        column_ids[column] = identifier

    qwen38_admitted = inventory_model_alerts(reader, selections, columns, owners, inventories)
    qwen38_union = {}
    for inventory in inventories:
        qwen38_union[inventory] = union_entries(rule_alerts[inventory], qwen38_admitted[inventory])
    replay_alerts = {'either': rule_alerts, 'either+llm': qwen38_union, 'llm': qwen38_admitted}

    model_counts = {'Qwen3.8-27B': model_selection_counts(selections, qwen38_admitted,
                                                          column_ids, rule_alerts)}
    if qwen4_selections is None:
        model_counts['Qwen4-35B-A3B-FP8'] = None
    else:
        qwen4_admitted = inventory_model_alerts(reader, qwen4_selections, columns, owners, inventories)
        qwen4_union = {}
        for inventory in inventories:
            qwen4_union[inventory] = union_entries(rule_alerts[inventory], qwen4_admitted[inventory])
        model_counts['Qwen4-35B-A3B-FP8'] = model_selection_counts(qwen4_selections, qwen4_admitted,
                                                                   column_ids, rule_alerts)

    primary_arms = make_arms('primary', MATCHERS, CAPACITIES)
    primary_runs = replay_group(reader, inventories, truth, verifiable, trusted, replay_alerts,
                                destination, primary_arms)
    assert_truth_budget_schedules(primary_runs)
    costs = run_cost_rows(primary_runs, reader)
    sampled_names = sorted(name for name in inventories if name.startswith('sampled_'))
    primary_contrasts = {}
    primary_contrasts['primary'] = summarize_contrasts(primary_runs, reader, 'primary', sampled_names)
    primary_contrasts['capacity_30'] = summarize_contrasts(primary_runs, reader, 'capacity_30', sampled_names)

    repeat_alerts = {'either': rule_alerts}
    repeat_admitted = inventory_model_alerts(reader, repeat_selections, columns, owners, inventories)
    repeat_union = {}
    for inventory in inventories:
        repeat_union[inventory] = union_entries(rule_alerts[inventory], repeat_admitted[inventory])
    repeat_alerts['either+llm'] = repeat_union
    repeat_alerts['llm'] = repeat_admitted
    repeat_arms = make_arms('repeat', MATCHERS, (15,))
    repeat_runs = replay_group(reader, inventories, truth, verifiable, trusted, repeat_alerts,
                               destination, repeat_arms)
    assert_truth_budget_schedules(repeat_runs)
    costs.extend(run_cost_rows(repeat_runs, reader))
    repeat_contrasts = summarize_contrasts(repeat_runs, reader, 'repeat', sampled_names)
    repeat_change = summarize_repeat_change(primary_runs, repeat_runs, reader, sampled_names)

    sensitivity_results = {
        'capacity_30_primary_contrasts': primary_contrasts['capacity_30'],
        'repeat_subset_primary_contrasts': repeat_contrasts,
        'repeat_subset_change_in_primary_contrast': repeat_change,
    }
    if qwen4_selections is not None:
        qwen4_alerts = {'either': rule_alerts, 'either+llm': qwen4_union, 'llm': qwen4_admitted}
        qwen4_arms = make_arms('llm4', MATCHERS, (15,))
        qwen4_runs = replay_group(reader, inventories, truth, verifiable, trusted, qwen4_alerts,
                                  destination, qwen4_arms)
        assert_truth_budget_schedules(qwen4_runs)
        costs.extend(run_cost_rows(qwen4_runs, reader))
        sensitivity_results['qwen4_primary_contrasts'] = summarize_contrasts(
            qwen4_runs, reader, 'llm4', sampled_names)
        parse_status = {
            'Qwen3.8-27B main plus reuse': dict(qwen38_statuses),
            'Qwen3.8-27B repeat subset': dict(repeat_statuses),
            'Qwen4-35B-A3B-FP8 main plus supplement': dict(qwen4_statuses),
            'Qwen4-35B-A3B-FP8 repeat subset': dict(qwen4_repeat_statuses),
        }
    else:
        sensitivity_results['qwen4_primary_contrasts'] = 'pending: Qwen4 replies for all 8,414 reused CVEs are not present'
        parse_status = {
            'Qwen3.8-27B main plus reuse': dict(qwen38_statuses),
            'Qwen3.8-27B repeat subset': dict(repeat_statuses),
            'Qwen4-35B-A3B-FP8 main kit replies (reuse pending)': dict(qwen4_statuses),
            'Qwen4-35B-A3B-FP8 repeat subset': dict(qwen4_repeat_statuses),
        }

    summary = {
        'design': {
            'first_day': FIRST, 'last_day': LAST, 'publication_last_day': PUBLICATION_LAST,
            'sampled_inventories': 200, 'named_inventories': 3,
            'matchers': list(MATCHERS), 'policies': list(POLICIES),
            'clock': 'dated', 'capacities_pct': list(CAPACITIES),
            'bootstrap': f'two-stage inventory and publication-week bootstrap, {DRAW_COUNT} draws, seed 20261123',
            'publication_first_date': date.fromordinal(FIRST).isoformat(),
            'publication_last_date': date.fromordinal(PUBLICATION_LAST).isoformat(),
            'replay_last_date': date.fromordinal(LAST).isoformat(),
            'qwen4_supplement': str(args.qwen4_supplement) if args.qwen4_supplement else None,
        },
        'input_digests': all_digests,
        'reply_source': source_text.strip(),
        'model_selection_counts': model_counts,
        'parse_status': parse_status,
        'contrasts': primary_contrasts,
        'sensitivities': sensitivity_results,
        'false_match_cost': aggregate_costs(costs),
        'false_match_cost_by_inventory': costs,
        'tests_before': 581,
        'tests_after': None,
    }
    inputs_path = destination / 'inputs.json'
    prepared_inputs = read_json(inputs_path)
    all_digests['results/epss/release/manifest.json'] = prepared_inputs['release_manifest_sha256']
    for name, digest in prepared_inputs['verified_release_files'].items():
        all_digests['results/epss/release/' + name] = digest
    for group in ('stage2', 'stage3'):
        for name, digest in prepared_inputs[group].items():
            all_digests['results/' + group + '/' + name] = digest
    all_digests['results/decision_chain/inventories.json'] = sha256_file(expected_inventory_path)
    all_digests['results/decision_chain/inputs.json'] = sha256_file(ROOT / 'decision_chain/inputs.json')
    prepared_inputs['decision_chain_llm_inputs'] = all_digests
    prepared_inputs['kit_counts'] = kit_manifest['counts']
    prepared_inputs['reply_source'] = source_text
    write_json(inputs_path, prepared_inputs)
    summary['runtime_seconds'] = time.perf_counter() - started
    write_json(destination / 'summary.json', summary)
    report_summary(summary, destination)
    print(f"Completed in {summary['runtime_seconds']:.1f} seconds; wrote {destination}", flush=True)


if __name__ == '__main__':
    main()

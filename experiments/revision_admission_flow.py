"""Account for changes to addressable pairs using the model replay's actual queue entries."""
from collections import Counter, defaultdict
import csv
import gzip
import json
from time import perf_counter

import numpy as np

from experiments import decision_chain_llm as chain
from experiments.decision_chain_inputs import FIRST, LAST, cohort_columns, inventory_index, verify_file
from experiments.decision_chain_llm_pooled import FIELDS, QWEN38, checked_counts
from experiments.decision_chain_replay import build_runs
from experiments.epss_cohort import replay_dated
from experiments.revision_batch3_inputs import OUTPUT, RESULTS, fingerprints, replay_inputs
from vulnasof.evaluation.outcomes import per_cve_outcomes
from vulnasof.signals.files import write_csv, write_json

DESTINATION = OUTPUT / 'B3'
POOLED = RESULTS / 'decision_chain_llm_pooled_v1/summary.json'
ARCHIVE = chain.DEFAULT_DESTINATION
EXPECTED = {
    'Two-tier': (6261, 2654, 3318, 664, 322, 342, 32, 310, 4, 49, -13, 2730, 2388, 2828, 703, 690),
    'CVSS': (6261, 2654, 3318, 664, 322, 342, 91, 251, 18, 55, 54, 2730, 2388, 2310, 1221, 1275),
}
COLUMNS = ('pairs', 'rules_publication', 'union_publication', 'model_only_publication', 'rules_later',
           'added_timely', 'ticketed', 'unticketed', 'other_gained', 'displaced', 'net',
           'rules_matching_misses', 'union_matching_misses', 'rules_ranking_misses', 'rules_covered', 'union_covered')


def model_admissions(reader, inventories, pooled, pins):
    """Use only the main decision-chain kit and its verified reuse rows."""
    source = chain.read_json(ARCHIVE / 'inputs.json')['decision_chain_llm_inputs']
    if chain.read_json(ARCHIVE / 'inventories.json')['sampled'] != inventories:
        raise ValueError('Model replay sample differs from the executable rankings')
    _, verified = chain.verify_kit()
    for filename, digest in verified.items():
        path = str(chain.KIT_ROOT / filename)
        if digest != source[path]:
            raise ValueError(f'Kit input differs for {path}')
        pins[path] = digest
    _, reused, replies, reuse_pins = chain.load_reuse_rows()
    for path, digest in reuse_pins.items():
        if digest != source['stage3_reuse/' + path]:
            raise ValueError(f'Reused input differs for {path}')
        pins[path] = digest
    main = chain.REPLIES_ROOT / 'replies_main/outputs.jsonl'
    pins[str(main)] = verify_file(main, source[str(main)])
    columns = cohort_columns(reader)
    selections = {}
    statuses = Counter()
    seen = chain.parse_records(chain.read_kit_records(), chain.load_reply_map(main, columns), selections, statuses)
    if seen.intersection(reused) or not (seen | reused.keys()) <= columns.keys():
        raise ValueError('Repeated or out-of-cohort input')
    chain.parse_records(reused.values(), replies, selections, statuses)
    if statuses != pooled['parse_status'][QWEN38]['main']:
        raise ValueError('Parsed reply status counts differ from the archived replay')
    return chain.inventory_model_alerts(reader, selections, columns, inventory_index(inventories), inventories)


def pair_records(runs, reader):
    """Keep the first rule/union admission and each policy's ticket date for the same pair."""
    records = defaultdict(dict)
    for run in runs:
        published = reader.catalog['published'][run.columns]
        listing = reader.listings[run.columns]
        outcomes = per_cve_outcomes(run.remediation, listing, published, LAST)
        for position in np.flatnonzero(run.is_affected & outcomes.addressable):
            key = (run.inventory, str(reader.catalog['identifiers'][run.columns[position]]))
            record = records[key]
            matcher = run.arm.matcher
            entry = int(run.entries[position])
            if record.setdefault(matcher, entry) != entry:
                raise ValueError('Admission varies with ranking')
            record.update(publication=int(published[position]), listing=int(listing[position]))
            record[run.arm.name] = int(run.remediation[position])
    return records


def admission_counts(records, policy):
    """Partition gains by whether rules would already have admitted the pair before listing."""
    totals = Counter()
    for row in records:
        publication, listing = row['publication'], row['listing']
        rules, union = row['either'], row['either+llm']
        before = 0 < row[f'either/{policy}/dated'] < listing
        after = 0 < row[f'either+llm/{policy}/dated'] < listing
        rules_timely = 0 < rules < listing
        union_timely = 0 < union < listing
        if (rules and not 0 < union <= rules) or (before and not rules_timely) or (after and not union_timely):
            raise ValueError('Inconsistent queue and coverage dates')
        model_only = union == publication and rules != publication
        added = union_timely and not rules_timely
        totals.update(pairs=1, rules_publication=rules == publication, union_publication=union == publication,
                      model_only_publication=model_only, rules_later=model_only and publication < rules < listing,
                      added_timely=added, ticketed=added and after, unticketed=added and not after,
                      other_gained=rules_timely and after and not before, displaced=before and not after,
                      net=int(after) - int(before), rules_matching_misses=not rules_timely,
                      union_matching_misses=not union_timely, rules_ranking_misses=rules_timely and not before,
                      rules_covered=before, union_covered=after)
    if (totals['added_timely'] != totals['rules_matching_misses'] - totals['union_matching_misses']
            or totals['net'] != totals['ticketed'] + totals['other_gained'] - totals['displaced']):
        raise ValueError('Timely admission or coverage changes do not reconcile')
    return totals


def run_admissions():
    start = perf_counter()
    reader, inventories, truth, verifiable, rules = replay_inputs()
    pooled = json.loads(POOLED.read_text())
    pins = fingerprints(POOLED)
    arms = chain.make_arms('pooled', ('either', 'either+llm'), (15,))
    paths = [ARCHIVE / 'inputs.json', ARCHIVE / 'inventories.json']
    for arm in arms:
        name = f"primary__{arm.matcher}__{arm.policy.replace('-', '_')}__capacity_15.csv"
        paths.append(ARCHIVE / 'outcomes' / name)
    for path in paths:
        pins[str(path)] = verify_file(path, pooled['input_digests'][str(path)])
    model = model_admissions(reader, inventories, pooled, pins)
    union = {}
    for name in inventories:
        union[name] = chain.union_entries(rules[name], model[name])
    runs = build_runs(inventories, truth, verifiable, None, {'either': rules, 'either+llm': union},
                      reader, FIRST, LAST, arms)
    chain.assert_truth_budget_schedules(runs)
    print('Reconstructed Qwen3.8 and rule admissions. Replaying four arms.', flush=True)
    replay_dated(reader, runs)
    counts = checked_counts(QWEN38, 15, runs, reader)
    for group in pooled['groups']:
        if group['model'] == QWEN38 and group['capacity_pct'] == 15:
            metrics = group['metrics']
            break
    for arm, values in counts.items():
        for field in (*FIELDS, 'matching_to_ranking', 'displaced', 'newly_covered'):
            if metrics[arm][field] != values[field]:
                raise ValueError(f'Pooled replay mismatch for {arm} {field}')
    records = pair_records(runs, reader)
    with gzip.open(DESTINATION / 'pair_dates.csv.gz', 'xt', newline='') as handle:
        writer = csv.writer(handle)
        fields = list(next(iter(records.values())))
        writer.writerow(['inventory', 'cve', *fields])
        for key, row in sorted(records.items()):
            writer.writerow([*key, *map(row.get, fields)])
    rows = []
    for policy in chain.POLICIES:
        name = policy.removesuffix('-any')
        counts = admission_counts(records.values(), policy)
        rows.append((name, *map(counts.__getitem__, COLUMNS)))
    write_csv(DESTINATION / 'admission_flow.csv', ('ranking', *COLUMNS), rows)
    write_json(DESTINATION / 'checks.json', {'inputs': pins, 'inventory_rows': len(runs), 'pooled_arms': len(arms),
                                            'seconds': perf_counter() - start})
    print(rows, flush=True)

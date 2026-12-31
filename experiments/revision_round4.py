"""Run the three post-hoc checks once, using only archived study inputs."""
from collections import defaultdict
import json
from time import perf_counter

from experiments.decision_chain_executable_inference import PRIMARY
from experiments.decision_chain_inputs import INVENTORY_COUNT, RELEASE_PIN, verify_file
from experiments.decision_chain_outcomes import ratio
from experiments.decision_chain_robustness_measurements import read_indicators
from experiments.revision_batch3_inputs import OUTPUT as BATCH
from experiments.revision_batch3_inputs import RANKINGS, RESULTS, RULES, SAMPLE, STAGE2, fingerprints
from experiments.revision_round4_admissions import ALLOWANCES, run_admissions
from experiments.revision_round4_delay import run_delay
from vulnasof.signals.files import write_csv, write_json

OUTPUT = RESULTS / 'revision_round4_v1'
INDICATORS = RANKINGS / 'primary_indicators.csv.gz'
COHORT = BATCH / 'C1/cohort_indicators.csv.gz'


def overlap_counts(dated, oracle):
    """Compare binary indicators over paired inventory–CVE identities, including misses."""
    if dated.keys() != oracle.keys():
        raise ValueError('Dated and oracle pair rosters differ')
    dated_count = sum(dated.values())
    oracle_count = sum(oracle.values())
    both = sum(hit and oracle[key] for key, hit in dated.items())
    return (dated_count, oracle_count, both, dated_count - both, oracle_count - both,
            ratio(dated_count, oracle_count), ratio(both, oracle_count))


def run_overlap(destination, pins):
    pins.update(fingerprints(COHORT))
    arms = defaultdict(dict)
    rankings = set()
    inventories = set()
    for path in (INDICATORS, COHORT):
        for (family, inventory, arm), cases in read_indicators(path).items():
            matcher, policy, clock = arm.split('/')
            if family != PRIMARY or matcher not in ('either', 'snapshot'):
                continue
            rankings.add((policy, clock))
            inventories.add(inventory)
            flags = arms[policy, clock, matcher]
            for cve, (_, _, covered) in cases.items():
                pair = inventory, cve
                if pair in flags:
                    raise ValueError(f'Duplicate pair for {arm} and {pair}')
                flags[pair] = covered
    roster = arms['Two-tier', 'dated', 'either'].keys()
    if len(roster) != 6261 or len(inventories) != INVENTORY_COUNT or len(rankings) != 11:
        raise ValueError('Incorrect primary pair roster')
    rows = []
    for policy, clock in sorted(rankings):
        dated = arms[policy, clock, 'either']
        oracle = arms[policy, clock, 'snapshot']
        if dated.keys() != roster:
            raise ValueError(f'Addressable pairs differ for {policy}/{clock}')
        rows.append((policy, clock, *overlap_counts(dated, oracle)))
    write_csv(destination / 'overlap.csv', ('ranking', 'score_clock', 'dated', 'oracle', 'both', 'dated_only',
                                           'oracle_only', 'count_ratio', 'retained_share'), rows)
    return {'pairs_per_arm': len(roster), 'comparisons': len(rows)}


def input_pins():
    """Record the shared inputs that the batch 3 loaders verify when rebuilding queues."""
    shared = BATCH / 'shared.json'
    reproduction = BATCH / 'C1/reproduction.json'
    pins = fingerprints(RESULTS / 'tasks/TASK_revision_round4.md', shared, reproduction, RULES, SAMPLE,
                        STAGE2 / 'final_truth.jsonl')
    original = json.loads(reproduction.read_text())['inputs']
    for path in (INDICATORS, ALLOWANCES):
        pins[str(path)] = verify_file(path, original[str(path)])
    manifest = RESULTS / 'epss/release/manifest.json'
    pins[str(manifest)] = verify_file(manifest, RELEASE_PIN)
    for name, digest in json.loads(manifest.read_text())['files'].items():
        pins[str(manifest.parent / name)] = digest
    return pins


def main():
    OUTPUT.mkdir(exist_ok=False)
    start = perf_counter()
    pins = input_pins()
    timings = {'shared_inputs': perf_counter() - start}
    for part in ('P1', 'P2', 'P3'):
        print(f'Running {part}', flush=True)
        destination = OUTPUT / part
        destination.mkdir()
        start = perf_counter()
        if part == 'P1':
            summary = run_overlap(destination, pins)
        elif part == 'P2':
            summary, model_records = run_admissions(destination, pins)
        else:
            summary = run_delay(destination, pins, model_records)
        timings[part] = perf_counter() - start
        write_json(destination / 'summary.json', summary)
        print(part, summary, flush=True)
    write_json(OUTPUT / 'inputs.json', pins)
    write_json(OUTPUT / 'timings.json', timings)


if __name__ == '__main__':
    main()

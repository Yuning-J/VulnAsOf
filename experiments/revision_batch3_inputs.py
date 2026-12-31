"""Shared retrospective inputs for the cohort and admission analyses."""
import gzip
import json
from time import perf_counter

from experiments.decision_chain_inputs import (
    INVENTORY_COUNT, LAST, RELEASE_PIN, cohort_columns, inventory_index, load_matching_inputs, project_truth, verify_file,
)
from experiments.decision_chain_matching import first_inventory_alerts
from experiments.revision_inputs import RANKINGS, RESULTS, release
from vulnasof.signals.files import sha256_file, write_json

OUTPUT = RESULTS / 'revision_batch3_v1'
BRIEF = RESULTS / 'tasks/TASK_revision_batch3.md'
SAMPLE = RESULTS / 'decision_chain/inventories.json'
STAGE2 = RESULTS / 'stage2'
RULES = OUTPUT / 'B3/rule_admissions.json.gz'


def fingerprints(*paths):
    pins = {}
    for path in paths:
        pins[str(path)] = sha256_file(path)
    return pins


def prepare_rules():
    """Build and preserve first admission days for all competitors in the sampled queues."""
    start = perf_counter()
    pins = fingerprints(BRIEF, RANKINGS / 'inputs.json', STAGE2 / 'cache_checksums.json',
                        STAGE2 / 'input_provenance.json', STAGE2 / 'truth_provenance.json', STAGE2 / 'artifacts.json')
    reader = release('epss', RELEASE_PIN, pins)
    archive = json.loads((RANKINGS / 'inputs.json').read_text())
    pins[str(SAMPLE)] = verify_file(SAMPLE, archive['archived_comparison_files']['inventories.json'])
    inventories = json.loads(SAMPLE.read_text())['sampled']
    records, dictionary, _, digests = load_matching_inputs(reader, STAGE2)
    cohort = cohort_columns(reader)
    if (len(inventories) != INVENTORY_COUNT or archive['stage2'] != digests
            or archive['release_manifest_sha256'] != reader.digest or max(dictionary.entries.values()) > LAST
            or len(cohort) != archive['cohort_cves'] or reader.manifest['schema_version'] != 7):
        raise ValueError('Replay input mismatch')
    for name, digest in digests.items():
        pins[str(STAGE2 / name)] = digest
    print('Verified release and matching inputs. Computing dated admission days.', flush=True)
    rules = first_inventory_alerts(records, cohort, dictionary, None, inventory_index(inventories), LAST)['either']
    with gzip.open(RULES, 'xt', compresslevel=3) as handle:
        json.dump(rules, handle)
    write_json(OUTPUT / 'shared.json', {'inputs': pins, 'rules_sha256': sha256_file(RULES),
                                       'seconds': perf_counter() - start})
    print('Saved dated rules for both replays.', flush=True)


def replay_inputs():
    shared = json.loads((OUTPUT / 'shared.json').read_text())
    verify_file(RULES, shared['rules_sha256'])
    for path in (SAMPLE, STAGE2 / 'final_truth.jsonl'):
        verify_file(path, shared['inputs'][str(path)])
    reader = release('epss', RELEASE_PIN, {})
    inventories = json.loads(SAMPLE.read_text())['sampled']
    cohort = cohort_columns(reader)
    owners = inventory_index(inventories)
    truth, verifiable = project_truth(STAGE2 / 'final_truth.jsonl', cohort, owners)
    rules = {}
    with gzip.open(RULES, 'rt') as handle:
        saved = json.load(handle)
    for name in inventories:
        rules[name] = {}
        for column, day in saved.get(name, {}).items():
            rules[name][int(column)] = day
    return reader, inventories, truth, verifiable, rules

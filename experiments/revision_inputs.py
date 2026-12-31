"""Verified offline inputs and dated queues for the revision replays."""
import json
from pathlib import Path

import numpy as np

from experiments.cvss_two_tier_gate import ARCHIVE, saved_schedules
from experiments.decision_chain_executable_rankings import DESTINATION as RANKINGS
from experiments.decision_chain_inputs import (
    FIRST, INVENTORY_COUNT, LAST, RELEASE_PIN, SAMPLE_FIRST, cohort_columns, inventory_index,
    load_matching_inputs, project_truth, verify_file,
)
from experiments.decision_chain_matching import first_inventory_alerts
from experiments.decision_chain_replay import Arm, build_runs
from vulnasof.engine.capacity import inflow_capacity
from vulnasof.signals.files import sha256_file
from vulnasof.signals.reader import SignalReader

RESULTS = Path('results')
OUTPUT = RESULTS / 'revision_diagnostics_v1'


def release(name, digest, pins):
    reader = SignalReader(RESULTS / name / 'release', digest)
    if (reader.manifest['first_day'], reader.manifest['last_day']) != (SAMPLE_FIRST, LAST):
        raise ValueError(f'Incorrect release window for {name}')
    pins[str(reader.directory / 'manifest.json')] = reader.digest
    for filename, value in reader.manifest['files'].items():
        pins[str(reader.directory / filename)] = value
    return reader


def inventory_inputs(pins):
    """Build the primary queues once, with no terminal or snapshot matcher."""
    reader = release('epss', RELEASE_PIN, pins)
    stage2 = RESULTS / 'stage2'
    sample = RESULTS / 'decision_chain/inventories.json'
    for path in (RESULTS / 'tasks/TASK_revision_diagnostics.md', RANKINGS / 'inputs.json',
                 RANKINGS / 'primary_indicators.csv.gz', RANKINGS / 'primary_outcomes.csv',
                 RANKINGS / 'allowances.csv', stage2 / 'cache_checksums.json', stage2 / 'input_provenance.json',
                 stage2 / 'truth_provenance.json', stage2 / 'artifacts.json'):
        pins[str(path)] = sha256_file(path)
    archive = json.loads((RANKINGS / 'inputs.json').read_text())
    pins[str(sample)] = verify_file(sample, archive['archived_comparison_files']['inventories.json'])
    inventories = json.loads(sample.read_text())['sampled']
    records, dictionary, _, digests = load_matching_inputs(reader, stage2)
    if (len(inventories) != INVENTORY_COUNT or archive['stage2'] != digests
            or archive['release_manifest_sha256'] != reader.digest or max(dictionary.entries.values()) > LAST):
        raise ValueError('Archived inventory sample or matching inputs differ')
    for name, digest in digests.items():
        pins[str(stage2 / name)] = digest
    cohort = cohort_columns(reader)
    owners = inventory_index(inventories)
    truth, verifiable = project_truth(stage2 / 'final_truth.jsonl', cohort, owners)
    print('Computing dated either admissions', flush=True)
    alerts = first_inventory_alerts(records, cohort, dictionary, None, owners, LAST)
    template = Arm('executable_rankings', 'either', 'CVSS-any', 'dated', 15, 'Two-tier')
    queues = build_runs(sorted(inventories), truth, verifiable, None, {'either': alerts['either']},
                        reader, FIRST, LAST, [template])
    return reader, queues


def catalogue_inputs(pins, inventory):
    artifacts = ARCHIVE / 'artifacts.json'
    pins[str(artifacts)] = sha256_file(artifacts)
    digests = json.loads(artifacts.read_text())['sha256']
    for name in ('run.json', 'schedules.npz', 'capacities.npz'):
        pins[str(ARCHIVE / name)] = verify_file(ARCHIVE / name, digests[name])
    archive = json.loads((ARCHIVE / 'run.json').read_text())
    # The VulRG schedules used per-file membership masking on schema 6.
    # Its schema-7 rerun encodes exactly that mask in the daily array.
    reader = inventory
    if reader.manifest['point_in_time_epss']['parent_manifest_sha256'] != archive['release_manifest_sha256']:
        raise ValueError('Unexpected parent of the point-in-time EPSS release')
    strict = RESULTS / 'epss/vulrg'
    for name in ('schedules.npz', 'capacities.npz'):
        pins[str(strict / name)] = verify_file(strict / name, digests[name])
    pins[str(strict / 'run.json')] = sha256_file(strict / 'run.json')
    if json.loads((strict / 'run.json').read_text())['release_manifest_sha256'] != reader.digest:
        raise ValueError('Unexpected release for the identical VulRG schedules')
    schedules, capacities = saved_schedules(reader)
    if not np.array_equal(inflow_capacity(reader.catalog['published'], SAMPLE_FIRST, LAST, 0.15), capacities[0.15]):
        raise ValueError('Continuous inflow schedule differs from the archive')
    return reader, schedules[0.15], capacities[0.15]

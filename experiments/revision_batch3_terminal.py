"""Recover only the static, bound CNA/ADP product fields for the archived terminal control."""
import csv
import gzip
from hashlib import sha256
import json
import sqlite3
from time import perf_counter

from experiments.decision_chain_inputs import (
    LAST, RELEASE_PIN, cohort_columns, inventory_index, load_matching_inputs, project_truth, verify_file,
)
from experiments.decision_chain_matching import terminal_inventory_matches
from experiments.decision_chain_terminal_construction import compare_admissions
from experiments.revision_batch3_inputs import OUTPUT, RANKINGS, RESULTS, SAMPLE, STAGE2, fingerprints, release
from vulnasof.matching.records import affected_names
from vulnasof.signals.files import sha256_file, write_json

DESTINATION = OUTPUT / 'C1'
ARCHIVE = RESULTS / 'stage1b'
BOUND = 'a7a63eae47e4810785c55f3a3aaefe6bc0070f14'
TERMINAL = DESTINATION / 'terminal_admissions.json.gz'


def bound_fields(cohort, pins):
    """The records table stores the bound object projection separately from dated points."""
    checks = json.loads((ARCHIVE / 'checks_summary.json').read_text())
    history = json.loads((ARCHIVE / 'history_summary.json').read_text())
    if (history['selected_commit'] != BOUND or history['bound_commit'] != BOUND
            or checks['archive_source']['commit'] != BOUND or not checks['snapshot']['agreement']
            or checks['snapshot']['differing_records'] or checks['snapshot']['history_only_records']):
        raise ValueError('The materialized terminal product fields lack bound-snapshot agreement')
    database = ARCHIVE / 'affected_history.sqlite'
    connection = sqlite3.connect(database.resolve().as_uri() + '?mode=ro&immutable=1', uri=True)
    fields = {}
    digest = sha256()
    try:
        for identifier in sorted(cohort):
            row = connection.execute('SELECT value FROM records WHERE cve = ? AND present = 1', (identifier,)).fetchone()
            if row is None:
                raise ValueError(f'Missing bound record for {identifier}')
            digest.update(f'{identifier}\t{row[0]}\n'.encode())
            fields[identifier] = affected_names(json.loads(row[0]))
    finally:
        connection.close()
    pins[f'{database} (sorted cohort records, CVE tab value LF)'] = digest.hexdigest()
    return fields


def prepare_terminal():
    start = perf_counter()
    construction = RESULTS / 'decision_chain/terminal_matcher/construction.csv'
    pins = fingerprints(ARCHIVE / 'checks_summary.json', ARCHIVE / 'history_summary.json', construction)
    archived = json.loads((RANKINGS / 'inputs.json').read_text())
    reader = release('epss', RELEASE_PIN, {})
    cohort = cohort_columns(reader)
    if (archived['cvelistV5_bound_commit'] != BOUND or archived['cvelistV5_cohort_records'] != len(cohort)
            or reader.manifest['affected_history']['selected_commit'] != BOUND):
        raise ValueError('Archive and static terminal source differ')
    verify_file(SAMPLE, archived['archived_comparison_files']['inventories.json'])
    inventories = json.loads(SAMPLE.read_text())['sampled']
    owners = inventory_index(inventories)
    records, dictionary, _, digests = load_matching_inputs(reader, STAGE2)
    if digests != archived['stage2'] or max(dictionary.entries.values()) > LAST:
        raise ValueError('Stage 2 inputs differ from archive')
    truth, verifiable = project_truth(STAGE2 / 'final_truth.jsonl', cohort, owners)
    print('Reading only bound product values for the archived cohort.', flush=True)
    fields = bound_fields(cohort, pins)
    print('Projecting terminal inventory admissions.', flush=True)
    nvd, either = terminal_inventory_matches(records, cohort, fields, dictionary, owners, LAST)
    entries, rows, _, exceptions = compare_admissions(reader, {'sampled': inventories}, truth, verifiable, nvd, either)
    with construction.open(newline='') as handle:
        saved = list(filter(is_sampled, csv.DictReader(handle)))
    if exceptions or len(saved) != len(inventories):
        raise ValueError('Terminal admission roster differs from archive')
    for row, expected in zip(rows, saved, strict=True):
        if row.keys() != expected.keys() or any(str(row[key]) != expected[key] for key in expected):
            raise ValueError(f"Terminal construction mismatch in {row['inventory']}")
    with gzip.open(TERMINAL, 'xt', compresslevel=3) as handle:
        json.dump(entries, handle)
    write_json(DESTINATION / 'terminal.json', {'inputs': pins, 'bound': BOUND, 'terminal_sha256': sha256_file(TERMINAL),
                                              'construction_rows': len(saved), 'seconds': perf_counter() - start})
    print('All archived terminal construction rows agree.', flush=True)


def is_sampled(row):
    return row['family'] == 'sampled'

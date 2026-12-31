"""Replay only the fixed terminal-matcher control under the two score clocks."""
import argparse
from datetime import datetime, timezone
from functools import partial
import gzip
import json
import os
from pathlib import Path
from uuid import UUID, uuid4

from experiments.decision_chain import OUTCOME_METRICS, save_rows, summarize_runs
from experiments.decision_chain_inputs import FIRST, LAST, RELEASE_PIN, cohort_columns, inventory_index, project_truth
from experiments.decision_chain_matching import terminal_inventory_matches
from experiments.decision_chain_outcomes import collect_terminal_contrasts, sample_distributions
from experiments.decision_chain_replay import Arm, build_run, replay
from experiments.decision_chain_terminal_baseline import baseline_digests, verify_baseline
from experiments.decision_chain_terminal_construction import compare_admissions
from experiments.decision_chain_terminal_inputs import load_terminal_inputs
from vulnasof.signals.files import write_csv, write_json
from vulnasof.signals.reader import SignalReader

EXCEPTION_FIELDS = ('family', 'inventory', 'cve', 'publication_day', 'listing_day', 'oracle_entry_day',
                    'nvd_entry_day', 'terminal_entry_day', 'terminal_miss_reason')


def write_selection(handle, run, day, tickets, _queue, selected):
    """Record every snapshot-clock day, including days without a selection."""
    record = [run.inventory, run.arm.name, day, tickets, selected.tolist()]
    handle.write(json.dumps(record, separators=(',', ':')) + '\n')


def evaluate_terminal(reader, inventories, terminal_entries, truth, verifiable, destination):
    """Run the two control cells using the core replay, budget and outcome functions."""
    runs = []
    publications = reader.catalog['published']
    for inventory in inventories:
        for clock in ('dated', 'snapshot'):
            arm = Arm('primary', 'terminal', 'Two-tier', clock, 15)
            runs.append(build_run(inventory, arm, terminal_entries[inventory], truth[inventory], verifiable,
                                  publications, FIRST, LAST, audit=clock == 'snapshot'))
    with gzip.open(destination / 'daily_selections.jsonl.gz', 'wt', compresslevel=3) as handle:
        replay(reader, runs, FIRST, LAST, 3, 9.0, partial(write_selection, handle))
    summaries, named = summarize_runs(runs, reader)
    rows = []
    for row in summaries:
        if row['publication_year'] == 'all':
            rows.append(row)
    return rows, named


def run_control(root, destination):
    chain, stage2 = root / 'decision_chain', root / 'stage2'
    archive_digests = baseline_digests(chain)
    reader = SignalReader(root / 'epss' / 'release', RELEASE_PIN)
    if reader.manifest['schema_version'] != 7 or reader.manifest['last_day'] != LAST:
        raise ValueError('Unexpected release schema or final score day')
    print('Verified pinned schema-7 release', flush=True)

    cohort = cohort_columns(reader)
    records, dictionary, affected, groups, provenance = load_terminal_inputs(reader, stage2, chain, cohort)
    inventories = {**groups['sampled'], **groups['named']}
    owners = inventory_index(inventories)
    truth_path = stage2 / 'final_truth.jsonl'
    truth, verifiable = project_truth(truth_path, cohort, owners)
    baseline, named_baseline, checks = verify_baseline(chain, reader, truth_path, inventories, groups['named'], truth)
    write_json(destination / 'baseline_check.json', checks)
    print(f"Reproduced {checks['inventory_cells']} archived cells, including {checks['audited_cells']} from daily audits",
          flush=True)
    write_json(destination / 'inputs.json', {**provenance, 'baseline_files': archive_digests})

    nvd, either = terminal_inventory_matches(records, cohort, affected, dictionary, owners, LAST)
    entries, construction, families, exceptions = compare_admissions(reader, groups, truth, verifiable, nvd, either)
    save_rows(destination / 'construction.csv', construction)
    save_rows(destination / 'construction_families.csv', families)
    write_csv(destination / 'admission_exceptions.csv', EXCEPTION_FIELDS, map(dict.values, exceptions))
    print('Constructed the status-gated terminal matches', flush=True)

    terminal, named_terminal = evaluate_terminal(reader, inventories, entries, truth, verifiable, destination)
    for inventory, indicators in named_terminal.items():
        named_baseline[inventory].update(indicators)
    contrasts = collect_terminal_contrasts(baseline + terminal, named_baseline)
    save_rows(destination / 'outcomes.csv', terminal)
    save_rows(destination / 'contrasts.csv', contrasts)
    outcomes = sample_distributions(terminal, ('scenario', 'arm', 'publication_year'), OUTCOME_METRICS)
    save_rows(destination / 'sampled_outcomes.csv', outcomes)
    effects = sample_distributions(contrasts, ('factorial', 'effect', 'publication_year'), ('difference',))
    save_rows(destination / 'sampled_contrasts.csv', effects)
    if baseline_digests(chain) != archive_digests:
        raise ValueError('Archived baseline artifacts changed during the control')
    print(f'Saved {len(terminal)} control outcomes and {len(contrasts)} paired contrasts', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--job-id', type=UUID)
    args = parser.parse_args()
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    root = Path('results')
    destination = root / 'decision_chain' / 'terminal_matcher'
    destination.mkdir(parents=True, exist_ok=True)
    job = {'job_id': str(args.job_id or uuid4()), 'started_utc': datetime.now(timezone.utc).isoformat()}
    write_json(destination / 'job.json', job)
    print(f"Job ID {job['job_id']}", flush=True)
    run_control(root, destination)
    job['replay_completed_utc'] = datetime.now(timezone.utc).isoformat()
    write_json(destination / 'job.json', job)


if __name__ == '__main__':
    main()

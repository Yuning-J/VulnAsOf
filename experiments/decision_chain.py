"""Run the preregistered stage-2b matching × ranking experiment offline."""
import gzip
import json
from collections import defaultdict
from functools import partial
from pathlib import Path

from experiments.decision_chain_inputs import FIRST, LAST
from experiments.decision_chain_outcomes import collect_contrasts, sample_distributions, summarize_run
from experiments.decision_chain_prepare import prepare
from experiments.decision_chain_replay import build_runs, replay
from vulnasof.signals.files import write_csv

OUTCOME_METRICS = ('coverage', 'addressable', 'preempted', 'matching_miss_share', 'ranking_or_capacity_miss_share',
                   'ticket_share_affected', 'ticket_share_false', 'ticket_share_unverifiable',
                   'ticket_utilization', 'mean_exposure')


def save_rows(path, rows):
    """Write homogeneous, insertion-ordered measurement rows."""
    write_csv(path, list(rows[0]), map(dict.values, rows))


def write_decision(handle, run, day, tickets, queue, selected):
    """Save one pre-selection queue and the CVEs chosen at that UTC close."""
    record = [run.inventory, run.arm.name, day, tickets, queue.tolist(), selected.tolist()]
    handle.write(json.dumps(record, separators=(',', ':')) + '\n')


def summarize_runs(runs, reader):
    """Summarize inventory schedules and collect named, CVE-aligned interval inputs."""
    rows = []
    named = defaultdict(dict)
    for run in runs:
        summaries, interval_inputs = summarize_run(run, reader.catalog['published'], reader.listings, LAST)
        rows.extend(summaries)
        if interval_inputs is not None:
            named[run.inventory][run.arm.name] = interval_inputs
    return rows, named


def evaluate(reader, inventories, truth, verifiable, trusted, alerts, destination, age_days, severity):
    """Replay fixed arms and write inventory outcomes, distributions and audit rows."""
    runs = build_runs(inventories, truth, verifiable, trusted, alerts, reader, FIRST, LAST)
    with gzip.open(destination / 'daily_audit.jsonl.gz', 'wt') as handle:
        replay(reader, runs, FIRST, LAST, age_days, severity, partial(write_decision, handle))
    rows, named = summarize_runs(runs, reader)
    save_rows(destination / 'outcomes.csv', rows)
    contrasts = collect_contrasts(rows, named)
    save_rows(destination / 'contrasts.csv', contrasts)
    arm_summaries = sample_distributions(rows, ('scenario', 'arm', 'publication_year'), OUTCOME_METRICS)
    save_rows(destination / 'sampled_outcomes.csv', arm_summaries)
    effect_summaries = sample_distributions(contrasts, ('factorial', 'effect', 'publication_year'), ('difference',))
    save_rows(destination / 'sampled_contrasts.csv', effect_summaries)
    print(f'Saved {len(rows)} inventory outcomes and {len(contrasts)} paired contrasts', flush=True)


def main():
    root = Path('results')
    destination = root / 'decision_chain'
    destination.mkdir(parents=True, exist_ok=True)
    age_days, severity = 3, 9.0
    inputs = prepare(root / 'epss' / 'release', root / 'stage2', root / 'stage3', destination)
    evaluate(*inputs, destination, age_days, severity)


if __name__ == '__main__':
    main()

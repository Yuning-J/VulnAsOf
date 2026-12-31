"""Run all four offline revision diagnostics from a fresh output directory."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from experiments.cna_breakdown import breakdown
from experiments.epss_listing_event_study import event_study, read_panel
from experiments.revision_inference import analyze
from experiments.revision_inputs import OUTPUT, catalogue_inputs, inventory_inputs
from experiments.revision_replay import run_replay
from experiments.revision_report import report
from vulnasof.signals.files import sha256_file, write_json


def test_suite(stage):
    with TemporaryDirectory(dir=OUTPUT) as cache, (OUTPUT / f'tests_{stage}.log').open('x') as log:
        environment = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='file',
                           MPLCONFIGDIR=str(Path(cache).resolve()), XDG_CACHE_HOME=str(Path(cache).resolve()))
        result = subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests'],
                                stdout=log, stderr=subprocess.STDOUT, env=environment)
        if stage == 'before':
            result.check_returncode()
        return result


def test_results():
    tests = {}
    for stage in ('before', 'after'):
        log = (OUTPUT / f'tests_{stage}.log').read_text()
        match = re.search(r'Ran (\d+) tests in ([\d.]+)s', log)
        status = log.rstrip().splitlines()[-1]
        if not match or not status.startswith(('OK', 'FAILED')):
            raise ValueError(f'Incomplete {stage} suite')
        tests[stage] = {'count': int(match[1]), 'elapsed': float(match[2]), 'status': status}
    return tests


def prepare():
    pins = {}
    started = perf_counter()
    inventory, queues = inventory_inputs(pins)
    catalogue, saved, capacities = catalogue_inputs(pins, inventory)
    timings = {'inputs_and_matching': perf_counter() - started}
    write_json(OUTPUT / 'inputs.json', pins)
    write_json(OUTPUT / 'timings.json', timings)
    print('Inputs ready', timings, flush=True)
    return inventory, queues, catalogue, saved, capacities, pins, timings


def code_digests():
    digests = {}
    for path in sorted(Path('experiments').glob('revision_*.py')):
        digests[str(path)] = sha256_file(path)
    for name in ('experiments/cna_breakdown.py', 'experiments/epss_listing_event_study.py',
                 'experiments/tie_and_scorer_sensitivity.py', 'tests/unit/experiments/test_revision_diagnostics.py',
                 'experiments/decision_chain_replay.py', 'experiments/decision_chain_executable_inference.py',
                 'experiments/cvss_two_tier_gate.py', 'experiments/decision_chain_inputs.py',
                 'experiments/decision_chain_matching.py', 'experiments/stage3_paper_decomposition.py',
                 'vulnasof/policies/ranking.py', 'vulnasof/evaluation/bootstrap.py', 'vulnasof/signals/reader.py'):
        digests[name] = sha256_file(Path(name))
    return digests


def analyze_replay(timings):
    started = perf_counter()
    results = analyze(read_panel())
    timings['inference_and_strata'] = perf_counter() - started
    write_json(OUTPUT / 'gate.json', results['gate'])
    write_json(OUTPUT / 'timings.json', timings)
    return results


def run_event():
    started = perf_counter()
    event = event_study(read_panel(), OUTPUT)
    elapsed = perf_counter() - started
    write_json(OUTPUT / 'event.json', event)
    return event, elapsed


def run_cna(pins):
    started = perf_counter()
    cna = breakdown(OUTPUT, pins)
    elapsed = perf_counter() - started
    write_json(OUTPUT / 'cna.json', cna)
    write_json(OUTPUT / 'inputs.json', pins)
    return cna, elapsed


def deliver(results, checks, event, cna, timings, *, suite_note=None):
    tests = test_results()
    pins = json.loads((OUTPUT / 'inputs.json').read_text())
    selected = {}
    for path in ('tasks/TASK_revision_diagnostics.md', 'epss/release/manifest.json', 'epss/release/epss.npy',
                 'epss/release/epss_metadata.json', 'epss/release/labels.npz', 'epss/release/catalog.npz',
                 'decision_chain/inventories.json', 'decision_chain_executable_rankings/primary_indicators.csv.gz',
                 'decision_chain_executable_rankings/primary_outcomes.csv', 'vulrg/schedules.npz',
                 'vulrg/capacities.npz', 'stage1b/release/manifest.json', 'stage1b/kev_coverage.csv',
                 'stage2/dictionary.jsonl', 'stage3/model_run/per_cve_audit.jsonl.gz',
                 'stage3/retrieval/paper_decomposition.csv'):
        selected['results/' + path] = pins['results/' + path]
    for stage, values in tests.items():
        timings['tests_' + stage] = values['elapsed']
    total = 0.0
    for value in timings.values():
        total += value['elapsed'] if isinstance(value, dict) else value
    timings['total_measured_work'] = total
    summary = {**results, 'event': event, 'cna': cna, 'checks': checks, 'timings': timings, 'tests': tests,
               'key_inputs': selected,
               'projection': json.loads((OUTPUT / 'projection.json').read_text())}
    if suite_note:
        summary['suite_note'] = suite_note
    write_json(OUTPUT / 'code.json', code_digests())
    write_json(OUTPUT / 'timings.json', timings)
    write_json(OUTPUT / 'summary.json', summary)
    (OUTPUT / 'REPORT.md').write_text(report(summary))
    print('Gate G1 branch', results['gate']['branch'], flush=True)


def main():
    if OUTPUT.exists():
        raise FileExistsError(f'Refusing an existing output directory: {OUTPUT}')
    OUTPUT.mkdir()
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    os.environ['GIT_ALLOW_PROTOCOL'] = 'file'
    test_suite('before')
    state = prepare()
    pins, timings = state[-2:]
    checks = run_replay(state)
    results = analyze_replay(timings)
    event, timings['listing_event_study'] = run_event()
    cna, timings['cna_breakdown'] = run_cna(pins)
    after = test_suite('after')
    deliver(results, checks, event, cna, timings)
    after.check_returncode()


if __name__ == '__main__':
    main()

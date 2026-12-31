"""Replay the complete policy grid, with fixed-capacity and legacy sensitivities."""
import argparse
import json
from pathlib import Path
import resource
import sys
import time

from vulnasof.engine.replay import simulate
from vulnasof.engine.run import configure_runs
from vulnasof.engine.storage import save_runs
from vulnasof.labels.store import read_labels
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.signals.reader import SignalReader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path, required=True)
    parser.add_argument('--release-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--choice', type=Path, required=True)
    parser.add_argument('--seed', type=int, required=True)
    parser.add_argument('--random-seeds', type=int, default=20)
    parser.add_argument('--capacities', nargs='+', type=float, required=True)
    parser.add_argument('--sensitivities', action='store_true')
    parser.add_argument('--sensitivity-capacity', type=float, default=0.15)
    arguments = parser.parse_args()
    started = time.perf_counter()
    reader = SignalReader(arguments.release, arguments.release_sha256)
    choice = json.loads(arguments.choice.read_text())
    labels = read_labels(arguments.release)
    size = len(reader.catalog['published'])
    label_sets = ('kev', 'kev_same_cohort', 'earliest_evidence')
    runs = configure_runs(size, arguments.capacities, arguments.seed, arguments.random_seeds, labels=label_sets)
    if arguments.sensitivities:
        runs.extend(configure_runs(size, (arguments.sensitivity_capacity,), arguments.seed, arguments.random_seeds, mode='fixed', labels=label_sets))
        runs.extend(configure_runs(size, (arguments.sensitivity_capacity,), arguments.seed, arguments.random_seeds, population='legacy', labels=label_sets))
    simulate(reader, runs, labels, choice['age_days'], choice['severity'])
    save_runs(arguments.output, runs, reader.digest, choice['age_days'], choice['severity'])
    divisor = 1024 * 1024 if sys.platform == 'darwin' else 1024
    write_json(arguments.output / 'measurements.json', {'seconds': time.perf_counter() - started,
               'peak_memory_mib': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / divisor, 'runs': len(runs),
               'seed': arguments.seed, 'random_seeds': arguments.random_seeds,
               'choice_sha256': sha256_file(arguments.choice), 'arguments': sys.argv[1:]})


if __name__ == '__main__':
    main()

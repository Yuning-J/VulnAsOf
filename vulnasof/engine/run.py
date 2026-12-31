"""State for one explicitly configured policy replay."""
from dataclasses import dataclass

import numpy as np


@dataclass
class Run:
    policy: str
    fraction: float
    mode: str
    population: str
    seed: int
    label_set: str
    remediation_days: np.ndarray
    generator: object
    offered_capacity: int = 0


def make_run(size, policy, fraction, mode, population, seed, label_set='kev'):
    generator = np.random.default_rng(seed) if policy == 'Random' else None
    return Run(policy, fraction, mode, population, seed, label_set, np.zeros(size, dtype=np.int32), generator)


def policy_names():
    return ('Random', 'FIFO', 'Newest-first', 'EPSS', 'LEV', 'SSVC', 'SSVC-then-EPSS', 'CVSS-NIST', 'CVSS-CNA',
            'CVSS-any', 'CVSS-CISA-ADP', 'Snapshot-NIST', 'Snapshot-CNA', 'Snapshot-any', 'KEV-first-EPSS',
            'KEV-first-CVSS-any', 'Two-tier', 'KEV-first-Two-tier', 'Oracle')


def configure_runs(size, capacities, seed, random_seeds, mode='inflow', population='primary', labels=('kev',)):
    runs = []
    for fraction in capacities:
        for name in policy_names():
            repetitions = random_seeds if name == 'Random' else 1
            label_sets = labels if name == 'Oracle' else ('kev',)
            for label_set in label_sets:
                for repetition in range(repetitions):
                    run_seed = seed + repetition if name == 'Random' else -1
                    runs.append(make_run(size, name, fraction, mode, population, run_seed, label_set))
    return runs


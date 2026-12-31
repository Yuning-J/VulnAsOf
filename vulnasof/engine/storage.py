"""Persist schedules together with the pinned release and run settings."""
import numpy as np

from vulnasof.signals.files import write_json


def save_runs(directory, runs, release_digest, age_days, severity):
    directory.mkdir(parents=True, exist_ok=True)
    schedules = np.lib.format.open_memmap(directory / 'schedules.npy', mode='w+', dtype=np.int32,
                                         shape=(len(runs), len(runs[0].remediation_days)))
    metadata = []
    for position, run in enumerate(runs):
        schedules[position] = run.remediation_days
        metadata.append({'run': position, 'policy': run.policy, 'capacity': run.fraction,
                         'mode': run.mode, 'population': run.population, 'seed': run.seed,
                         'label_set': run.label_set, 'offered_capacity': run.offered_capacity,
                         'total_remediations': int(np.count_nonzero(run.remediation_days))})
    schedules.flush()
    write_json(directory / 'runs.json', {'release_sha256': release_digest, 'age_days': age_days,
                                        'severity': severity, 'runs': metadata})

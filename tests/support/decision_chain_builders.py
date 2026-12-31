"""Small release and replay fixtures for decision-chain tests."""
import numpy as np

from experiments.decision_chain_inputs import FIRST
from experiments.decision_chain_replay import Arm, build_run
from support.builders import raw_release
from vulnasof.signals.files import write_manifest
from vulnasof.signals.reader import SignalReader

LAST = FIRST + 3


def release_fixture(root, publications=(0, 0, 0, 0), listed=None,
                    dated_cvss=(-1, -1, -1, -1), final_cvss=(-1, -1, -1, -1), rejected=None, pauses=()):
    """Create a checksummed four-CVE release with independent score clocks."""
    directory, _ = raw_release(root)
    with np.load(directory / 'catalog.npz', allow_pickle=False) as archive:
        catalog = dict(archive.items())
    catalog['published'] = FIRST + np.array(publications)
    catalog['snapshot'][:, 3] = final_cvss
    np.savez(directory / 'catalog.npz', **catalog)

    cvss = np.full((4, 4), -1, dtype=np.int16)
    cvss[:, 3] = dated_cvss
    np.savez(directory / 'cvss.npz', columns=np.arange(4), days=catalog['published'], scores=cvss)
    today = (0.1, 0.9, 0.8, 0.2)
    epss = np.array([today, today, today, (0.1, 0.2, 0.3, 0.99)], dtype=np.float32)
    np.save(directory / 'epss.npy', epss)
    np.save(directory / 'kev.npy', np.zeros(4, dtype=np.int32) if listed is None else listed)
    status = None
    if rejected is not None or pauses:
        rejections = np.zeros(4, dtype=np.int32) if rejected is None else np.array(rejected)
        np.save(directory / 'rejections.npy', rejections)
        (directory / 'snapshot_records.jsonl').write_text((root / 'snapshot.jsonl').read_text())
        status = {'last_complete_day': LAST, 'rejection_pauses': pauses}
    digest = write_manifest(directory, FIRST, LAST, root / 'provenance.tsv', status)
    return SignalReader(directory, digest)


def fixture_run(reader, entries, affected, *, policy='Two-tier', clock='dated', matcher='either',
                capacity=30, verifiable=(0, 1, 2, 3)):
    arm = Arm('primary', matcher, policy, clock, capacity)
    return build_run('fixture', arm, entries, dict.fromkeys(affected), set(verifiable),
                     reader.catalog['published'], FIRST, LAST, audit=True)

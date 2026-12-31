"""A real release with enough arrivals to offer a remediation seat."""
import json
from pathlib import Path

from vulnasof.signals.build import build_release
from support.builders import raw_release, sample_vector


def populated_release(root):
    root = Path(root)
    original, digest = raw_release(root)
    with (root / 'snapshot.jsonl').open('a') as handle:
        for number in range(1000, 1024):
            record = {'cve_id': 'CVE-2024-' + str(number), 'published': '2024-01-01',
                      'cvss': [{'version': '3.1', 'vector_string': sample_vector(),
                                'base_score': 9.8, 'scorer': 'vendor'}], 'ssvc': []}
            handle.write(json.dumps(record) + '\n')
    first_day = 738886
    release = root / 'populated'
    digest = build_release(release, root / 'snapshot.jsonl', root / 'history', root / 'epss',
                           root / 'kev.csv', root / 'reports.db', root / 'patches.csv', root / 'provenance.tsv',
                           first_day, first_day + 3, first_day, first_day + 3, [first_day + 1])
    return release, digest

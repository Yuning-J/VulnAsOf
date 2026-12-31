"""Stream the normalized NVD snapshot, validating stored vector/score pairs."""
import json

from vulnasof.asof.vectors import base_score, normalize_vector, scorer_class
from vulnasof.sources.ssvc import parse_assessments
from vulnasof.sources.validation import cve_identifier, utc_day


def read_snapshot(path, last_day):
    identifiers = set()
    with path.open() as snapshot_file:
        for line in snapshot_file:
            record = json.loads(line)
            identifier = cve_identifier(record['cve_id'])
            if identifier in identifiers:
                raise ValueError(f'Duplicate snapshot CVE: {identifier}')
            identifiers.add(identifier)
            published_day = utc_day(record['published'])
            vectors = []
            for metric in record['cvss']:
                version = metric['version']
                vector = normalize_vector(version, metric['vector_string'])
                score = base_score(version, vector)
                if score != round(metric['base_score'] * 10):
                    raise ValueError(f'Snapshot vector/score disagreement: {identifier} {vector}')
                vectors.append((scorer_class(metric['scorer']), version, vector))
            assessments = parse_assessments(record['ssvc'])
            if published_day <= last_day:
                yield identifier, published_day, vectors, assessments

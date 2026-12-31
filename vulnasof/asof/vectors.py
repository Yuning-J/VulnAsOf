"""CVSS normalization and scorer attribution; scores are integer tenths."""
from functools import lru_cache
import re

from cvss import CVSS2, CVSS3, CVSS4


def scorer_class(source):
    if source.lower() == 'nvd@nist.gov':
        return 0
    if source.lower() == '134c704f-9b21-4f2e-91b3-4a467353bcc0':
        return 2
    return 1


def normalize_vector(version, vector):
    normalized = vector.strip().strip('()').strip()
    if version == '2.0':
        return normalized.removeprefix('CVSS:2.0/')
    if not normalized.startswith('CVSS:'):
        normalized = 'CVSS:' + version + '/' + normalized
    return normalized


@lru_cache(maxsize=100000)
def base_score(version, vector):
    """Compute integer tenths with cvss 3.6; invalid vectors raise ValueError."""
    if version == '2.0':
        score = CVSS2(vector).base_score
    elif version in ('3.0', '3.1'):
        score = CVSS3(vector).base_score
    elif version == '4.0':
        score = CVSS4(vector).base_score
    else:
        raise ValueError(f'Unsupported CVSS version: {version}')
    return round(float(score) * 10)


def history_vector(value, detail_type, source):
    """A display name overrides the event source, including for bare V2 vectors."""
    versions = {'CVSS V2': '2.0', 'CVSS V3': '3.0', 'CVSS V3.1': '3.1', 'CVSS V4.0': '4.0'}
    if not isinstance(value, str) or not value.strip():
        raise ValueError('Empty or non-string history vector')
    match = re.search(r'(?:CVSS:[234]\.\d/)?AV:', value)
    if match is None:
        raise ValueError(f'No vector in {value!r}')
    display = value[:match.start()].strip().rstrip('(: ').strip()
    classification = scorer_class(source)
    if display:
        classification = {'NIST': 0, 'CISA-ADP': 2}.get(display.upper(), 1)
    vector = value[match.start():].strip().strip('()')
    version = vector[5:8] if vector.startswith('CVSS:') else versions[detail_type]
    vector = normalize_vector(version, vector)
    base_score(version, vector)
    return classification, version, vector

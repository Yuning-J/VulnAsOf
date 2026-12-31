"""Parse CISA Coordinator SSVC assessments from snapshot records."""
from vulnasof.sources.validation import utc_day


def parse_assessments(assessments):
    observations = []
    for assessment in assessments:
        if assessment['role'] != 'CISA Coordinator':
            continue
        points = assessment['decision_points']
        exploitation = {'active': 3, 'poc': 2, 'none': 1}
        automatable = {'yes': 2, 'no': 1}
        impact = {'total': 2, 'partial': 1}
        for field, choices in (('exploitation', exploitation), ('automatable', automatable), ('technical_impact', impact)):
            if field in points and points[field] not in choices:
                raise ValueError(f'Unknown SSVC {field}: {points[field]!r}')
        rank = exploitation.get(points.get('exploitation'), 0) * 9
        rank += automatable.get(points.get('automatable'), 0) * 3
        rank += impact.get(points.get('technical_impact'), 0)
        observations.append((utc_day(assessment['assessed_at']), rank, points))
    return observations

"""Add source-specific evidence without changing any legacy label column."""
import numpy as np

SOURCES = ('inthewild', 'project_zero', 'adp_active', 'msrc')


def earliest_dates(columns, sources):
    earliest = np.zeros(len(columns[sources[0]]), dtype=np.int32)
    attribution = np.full(len(earliest), '', dtype='<U128')
    for source in sources:
        dates = columns[source]
        earlier = (dates > 0) & ((earliest == 0) | (dates < earliest))
        tied = (dates > 0) & (dates == earliest)
        earliest[earlier] = dates[earlier]
        attribution[earlier] = source
        attribution[tied] = np.char.add(np.char.add(attribution[tied], ';'), source)
    return earliest, attribution


def extend_labels(identifiers, legacy, rejections, source_dates, cutoff, *, msrc_rules=None):
    extended = dict(legacy)
    for source in (*SOURCES, 'adp_poc_or_active'):
        days = np.zeros(len(identifiers), dtype=np.int32)
        for column, identifier in enumerate(identifiers):
            day = source_dates[source].get(str(identifier), 0)
            if 0 < day <= cutoff and not rejections[column]:
                days[column] = day
        extended[source] = days
    dating_rules = np.full(len(identifiers), '', dtype='<U32')
    if msrc_rules is not None:
        for column, identifier in enumerate(identifiers):
            if not rejections[column]:
                dating_rules[column] = msrc_rules.get(str(identifier), '')
    extended['msrc_dating_rule'] = dating_rules
    earliest, attribution = earliest_dates(extended, SOURCES)
    extended['extended_non_kev'] = earliest
    extended['extended_non_kev_sources'] = attribution
    dated_sources = dict(extended, kev=np.where((legacy['kev'] <= cutoff) & (rejections == 0), legacy['kev'], 0))
    earliest, attribution = earliest_dates(dated_sources, ('kev', *SOURCES))
    extended['extended_evidence_all'] = earliest
    extended['extended_evidence_sources'] = attribution
    return extended

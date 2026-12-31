"""Project released histories and compute rolling vendor counts without lookahead."""
from dataclasses import dataclass
from datetime import date
import gzip
import json
from math import log1p

import numpy as np

from experiments.check_products import point_groups
from vulnasof.matching.measures import candidate_days
from vulnasof.matching.records import ProductRecord, affected_names, facts_on, value_on, vulnerable_products
from vulnasof.preferences.features import feature_names, project_features


@dataclass
class FeatureHistory:
    column: int
    cve: str
    published: int
    points: list


def is_visible(record, day):
    if day < record.published or (record.rejected and day >= record.rejected):
        return False
    return not any(retired <= day < resumed for retired, resumed in record.pauses)


def project_history(record, vectors, cwes, matcher, dictionary, perimeter, first_day, last_day):
    """Project only source states and dictionary entries visible on each day."""
    start = max(first_day, record.published)
    days = {start}
    days.update(candidate_days(record, dictionary, last_day))
    for points in (vectors, cwes):
        for day, value in points:
            if start <= day <= last_day:
                days.add(day)
    history = []
    previous = None
    for day in sorted(days):
        if not start <= day <= last_day:
            continue
        if is_visible(record, day):
            prediction = matcher.match(facts_on(record, day), day)
            values, vendors = project_features(value_on(vectors, day), value_on(cwes, day), prediction.products, perimeter)
        else:
            values, vendors = (None,) * (len(feature_names()) - 1), ()
        state = values, vendors
        if state != previous:
            history.append((day, values, vendors))
            previous = state
    return FeatureHistory(record.column, record.identifier, record.published, history)


def read_histories(release, catalog, rejections, pauses, matcher, dictionary, perimeter, first_day, last_day):
    """Stream the four raw, catalogue-ordered release fact files; no final truth."""
    histories = []
    groups = []
    for name in ('configurations', 'affected_products', 'cvss_vectors', 'cwes'):
        groups.append(point_groups(release / (name + '.jsonl')))
    for configuration_group, affected_group, vector_group, cwe_group in zip(*groups, strict=True):
        column, configurations = configuration_group
        if any(group[0] != column for group in (affected_group, vector_group, cwe_group)):
            raise ValueError('Release fact columns differ')
        reduced_configurations = []
        for day, roots in configurations:
            reduced_configurations.append((day, vulnerable_products(roots)))
        reduced_affected = []
        for day, entries in affected_group[1]:
            reduced_affected.append((day, affected_names(entries)))
        record = ProductRecord(column, str(catalog['identifiers'][column]), int(catalog['published'][column]),
                               reduced_configurations, reduced_affected, int(rejections[column]), pauses.get(column, ()), 0, 0)
        histories.append(project_history(record, vector_group[1], cwe_group[1], matcher, dictionary, perimeter, first_day, last_day))
        if column % 50000 == 0:
            print('Projected histories', column, flush=True)
    if len(histories) != len(catalog['identifiers']):
        raise ValueError('Feature export must cover every catalogue CVE')
    return histories


def vendor_counts(histories, first_day, last_day):
    """Count each matched CVE once/vendor on t with publication in [t-365,t).

    Vendor identity is determined from that CVE's own matching state on t.
    Intervals stop when the product state disappears or follow-up ages out.
    """
    differences = {}
    for history in histories:
        for position, (day, values, vendors) in enumerate(history.points):
            end = history.points[position + 1][0] if position + 1 < len(history.points) else last_day + 1
            start = max(day, history.published + 1, first_day)
            end = min(end, history.published + 366, last_day + 1)
            if start >= end:
                continue
            for vendor in vendors:
                if vendor not in differences:
                    differences[vendor] = np.zeros(last_day - first_day + 2, dtype=np.int32)
                differences[vendor][start - first_day] += 1
                differences[vendor][end - first_day] -= 1
    for counts in differences.values():
        np.cumsum(counts, out=counts)
    return differences


def history_vectors(history, counts, first_day, last_day):
    """Yield all actual vector changes, including daily rolling-count changes.

    For multiple matched vendors, use the largest vendor count: a fixed
    aggregation selecting the most active matched vendor, without summing or
    double-counting cross-vendor CVEs. Missing matched vendors remain null.
    """
    previous = None
    for position, (day, values, vendors) in enumerate(history.points):
        end = history.points[position + 1][0] if position + 1 < len(history.points) else last_day + 1
        if not vendors:
            vector = list(values) + [None]
            if vector != previous:
                yield day, vector
                previous = vector
            continue
        activity = np.zeros(end - day, dtype=np.int32)
        for vendor in vendors:
            if vendor in counts:
                np.maximum(activity, counts[vendor][day - first_day:end - first_day], out=activity)
        offsets = np.r_[0, np.flatnonzero(activity[1:] != activity[:-1]) + 1]
        for offset in offsets:
            vector = list(values) + [log1p(int(activity[offset]))]
            if vector != previous:
                yield day + int(offset), vector
                previous = vector


def export_features(histories, counts, first_day, last_day, destination):
    """Write deterministic gzip JSONL [CVE, ISO day, raw vector] and pub vectors."""
    publication_vectors = np.full((len(histories), len(feature_names())), np.nan)
    total = 0
    calendar = {}
    for day in range(first_day, last_day + 1):
        calendar[day] = date.fromordinal(day).isoformat()
    index = {}
    with destination.open('wb') as archive:
        for history in histories:
            lines = []
            for day, vector in history_vectors(history, counts, first_day, last_day):
                lines.append(json.dumps([history.cve, calendar[day], vector], separators=(',', ':'), allow_nan=False) + '\n')
                total += 1
                if day == history.published:
                    publication_vectors[history.column] = vector
            offset = archive.tell()
            member = gzip.compress(''.join(lines).encode(), compresslevel=1, mtime=0)
            archive.write(member)
            index[history.cve] = [offset, len(member), len(lines)]
            if history.column % 50000 == 0:
                print('Exported', history.column, 'CVEs;', total, 'points', flush=True)
    index_path = destination.with_name('index.json.gz')
    index_path.write_bytes(gzip.compress(json.dumps(index, separators=(',', ':')).encode(), mtime=0))
    return publication_vectors, total

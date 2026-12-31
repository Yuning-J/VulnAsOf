"""Verify daily signal equality over shared CVEs and the common release window."""
import argparse
import json
from pathlib import Path

import numpy as np

from vulnasof.signals.files import verify_release, write_json


def fact_groups(path):
    column = None
    points = []
    with path.open() as facts_file:
        for line in facts_file:
            point_column, day, value = json.loads(line)
            if column is not None and point_column != column:
                yield column, points
                points = []
            column = point_column
            points.append((day, value))
    if column is not None:
        yield column, points


def canonical_points(points, first_day, last_day, vectors=False):
    canonical = []
    previous = object()
    for day, value in sorted(points, key=point_day):
        if day > last_day:
            continue
        if vectors:
            value.sort()
        day = max(first_day, day)
        if canonical and canonical[-1][0] == day:
            canonical.pop()
            previous = canonical[-1][1] if canonical else object()
        if value != previous:
            canonical.append((day, value))
            previous = value
    return canonical


def point_day(point):
    return point[0]


def compare_fact_files(old_path, new_path, old_columns, first_day, last_day):
    old_groups = iter(fact_groups(old_path))
    pending = next(old_groups, None)
    new_groups = iter(fact_groups(new_path))
    new_pending = next(new_groups, None)
    mismatches = []
    for column in range(len(old_columns)):
        old_column = int(old_columns[column])
        while pending is not None and pending[0] < old_column:
            pending = next(old_groups, None)
        old_points = pending[1] if pending is not None and pending[0] == old_column else []
        points = []
        if new_pending is not None and new_pending[0] == column:
            points = new_pending[1]
            new_pending = next(new_groups, None)
        vectors = old_path.name == 'cvss_vectors.jsonl'
        old_points = canonical_points(old_points, first_day, last_day, vectors)
        new_points = canonical_points(points, first_day, last_day, vectors)
        if old_points != new_points:
            mismatches.append(column)
    return mismatches


def compare_signals(old_directory, new_directory, output):
    old_manifest, old_digest = verify_release(old_directory)
    new_manifest, new_digest = verify_release(new_directory)
    first_day = max(old_manifest['first_day'], new_manifest['first_day'])
    last_day = min(old_manifest['last_day'], new_manifest['last_day'])
    with np.load(old_directory / 'catalog.npz', allow_pickle=False) as catalog:
        old_identifiers = catalog['identifiers']
        old_published = catalog['published']
        old_snapshot = catalog['snapshot']
    with np.load(new_directory / 'catalog.npz', allow_pickle=False) as catalog:
        identifiers = catalog['identifiers']
        published = catalog['published']
        snapshot = catalog['snapshot']
    lookup = {}
    for column, identifier in enumerate(old_identifiers):
        lookup[str(identifier)] = column
    old_columns = []
    for identifier in identifiers:
        old_columns.append(lookup[str(identifier)])
    old_columns = np.array(old_columns)
    checks = {'publication': int(np.count_nonzero(published != old_published[old_columns])),
              'snapshot_scores': int(np.count_nonzero(snapshot != old_snapshot[old_columns]))}
    for filename in ('epss.npy', 'lev.npy'):
        old_scores = np.load(old_directory / filename, mmap_mode='r', allow_pickle=False)
        new_scores = np.load(new_directory / filename, mmap_mode='r', allow_pickle=False)
        count = 0
        for day in range(first_day, last_day + 1):
            old_row = old_scores[day - old_manifest['first_day'], old_columns]
            new_row = new_scores[day - new_manifest['first_day']]
            count += int(np.count_nonzero(old_row != new_row))
        checks[filename] = count
    old_metadata = json.loads((old_directory / 'epss_metadata.json').read_text())
    new_metadata = json.loads((new_directory / 'epss_metadata.json').read_text())
    checks['epss_metadata'] = int(old_metadata[:len(new_metadata)] != new_metadata)
    for filename in ('cvss_vectors.jsonl', 'descriptions.jsonl', 'cwes.jsonl', 'ssvc_facts.jsonl'):
        mismatches = compare_fact_files(old_directory / filename, new_directory / filename, old_columns, first_day, last_day)
        checks[filename] = len(mismatches)
        write_json(output.parent / (filename.replace('.', '_') + '_mismatches.json'), mismatches)
    old_cvss = {}
    new_cvss = {}
    with np.load(old_directory / 'cvss.npz', allow_pickle=False) as archive:
        for field in archive.files:
            old_cvss[field] = archive[field]
    with np.load(new_directory / 'cvss.npz', allow_pickle=False) as archive:
        for field in archive.files:
            new_cvss[field] = archive[field]
    old_values = np.full((len(old_identifiers), 4), -1, dtype=np.int16)
    new_values = np.full((len(identifiers), 4), -1, dtype=np.int16)
    old_position = 0
    new_position = 0
    old_assessments = np.load(old_directory / 'ssvc.npy', allow_pickle=False)
    new_assessments = np.load(new_directory / 'ssvc.npy', allow_pickle=False)
    old_points = np.zeros(len(old_identifiers), dtype=np.int16)
    new_points = np.zeros(len(identifiers), dtype=np.int16)
    old_assessment_position = 0
    new_assessment_position = 0
    checks['cvss_daily_values'] = 0
    checks['ssvc_daily_values'] = 0
    for day in range(first_day, last_day + 1):
        while old_position < len(old_cvss['days']) and old_cvss['days'][old_position] <= day:
            old_values[old_cvss['columns'][old_position]] = old_cvss['scores'][old_position]
            old_position += 1
        while new_position < len(new_cvss['days']) and new_cvss['days'][new_position] <= day:
            new_values[new_cvss['columns'][new_position]] = new_cvss['scores'][new_position]
            new_position += 1
        while old_assessment_position < len(old_assessments) and old_assessments[old_assessment_position, 1] <= day:
            column, assessed_day, points = old_assessments[old_assessment_position]
            old_points[column] = points
            old_assessment_position += 1
        while new_assessment_position < len(new_assessments) and new_assessments[new_assessment_position, 1] <= day:
            column, assessed_day, points = new_assessments[new_assessment_position]
            new_points[column] = points
            new_assessment_position += 1
        checks['cvss_daily_values'] += int(np.count_nonzero(old_values[old_columns] != new_values))
        checks['ssvc_daily_values'] += int(np.count_nonzero(old_points[old_columns] != new_points))
    old_listings = np.load(old_directory / 'kev.npy', allow_pickle=False)[old_columns]
    new_listings = np.load(new_directory / 'kev.npy', allow_pickle=False)
    checks['kev_membership'] = int(np.count_nonzero(np.where(old_listings <= last_day, old_listings, 0) != new_listings))
    summary = {'old_manifest': old_digest, 'new_manifest': new_digest, 'shared_cves': len(identifiers),
               'first_day': first_day, 'last_day': last_day, 'differences': checks, 'passed': all(count == 0 for count in checks.values())}
    write_json(output, summary)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--old', type=Path, required=True)
    parser.add_argument('--new', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    options = parser.parse_args()
    print(json.dumps(compare_signals(options.old, options.new, options.output), indent=2))


if __name__ == '__main__':
    main()

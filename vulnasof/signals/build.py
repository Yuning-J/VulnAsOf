"""Build a self-contained, versioned signal release from local raw sources."""
from collections import Counter
import json

import numpy as np

from vulnasof.asof.reconstruction import reconstruct_cve, scores_from_vectors
from vulnasof.labels.store import build_labels
from vulnasof.signals.daily import build_daily
from vulnasof.signals.text import build_text
from vulnasof.signals.files import sha256_file, write_json, write_manifest
from vulnasof.sources.evidence import read_patch_dates, read_reports
from vulnasof.sources.history import index_history
from vulnasof.sources.kev import read_kev
from vulnasof.sources.snapshot import read_snapshot
from vulnasof.sources.provenance import verify_provenance


def build_release(directory, snapshot_path, history_directory, epss_directory, kev_path,
                  reports_path, patch_dates_path, provenance_path, first_day, last_day,
                  history_first_day, evidence_last_day, allowed_missing_days, snapshot_metadata=None, rejection_days=None,
                  *, daily_builder=build_daily):
    """Create a new release directory; never overwrite an existing release."""
    archive_digests = verify_provenance(provenance_path, (history_directory, epss_directory))
    listings = read_kev(kev_path, last_day)
    reports, report_exclusions = read_reports(reports_path, evidence_last_day)
    patch_dates, patch_exclusions = read_patch_dates(patch_dates_path, last_day)
    directory.mkdir(parents=True, exist_ok=False)
    identifiers = []
    publication_days = []
    snapshot_scores = []
    assessment_points = []
    with (directory / 'snapshot_vectors.jsonl').open('w') as vector_file, (directory / 'ssvc_facts.jsonl').open('w') as assessment_file:
        for identifier, published_day, vectors, assessments in read_snapshot(snapshot_path, last_day):
            column = len(identifiers)
            identifiers.append(identifier)
            publication_days.append(published_day)
            snapshot_scores.append(scores_from_vectors(Counter(vectors)))
            vector_file.write(json.dumps(vectors) + '\n')
            for assessed_day, rank, points in assessments:
                assessment_points.append((column, assessed_day, rank))
                assessment_file.write(json.dumps([column, assessed_day, points]) + '\n')
    identifiers = np.array(identifiers)
    publication_days = np.array(publication_days, dtype=np.int32)
    lexical = np.empty(len(identifiers), dtype=np.int32)
    lexical[np.argsort(identifiers)] = np.arange(len(identifiers))
    np.savez(directory / 'catalog.npz', identifiers=identifiers, published=publication_days,
             snapshot=np.array(snapshot_scores, dtype=np.int16), lexical=lexical)
    assessments = np.array(assessment_points, dtype=np.int32).reshape(-1, 3)
    assessments = assessments[np.argsort(assessments[:, 1], kind='stable')]
    np.save(directory / 'ssvc.npy', assessments)
    columns = {}
    for column, identifier in enumerate(identifiers):
        columns[str(identifier)] = column
    labels = build_labels(identifiers, publication_days, listings, reports, patch_dates, first_day, evidence_last_day)
    # Historical KEV membership remains a dated fact even when evaluation excludes a later-rejected CVE.
    kev_signal_days = labels['kev'].copy()
    if rejection_days is not None:
        retired = np.zeros(len(identifiers), dtype=np.int32)
        for identifier, rejected_day in rejection_days.items():
            if identifier in columns:
                retired[columns[identifier]] = rejected_day
        np.save(directory / 'rejections.npy', retired)
        # Rejected CVEs are arrivals for capacity, but cannot enter any label denominator.
        for field in labels:
            labels[field][retired > 0] = '' if field == 'evidence_sources' else 0
    np.savez(directory / 'labels.npz', **labels)
    np.save(directory / 'kev.npy', kev_signal_days)
    write_json(directory / 'patch_date_exclusions.json', patch_exclusions)
    write_json(directory / 'report_identifier_exclusions.json', report_exclusions)
    if report_exclusions:
        print(f'Quarantined {len(report_exclusions)} non-CVE report identifiers; see report_identifier_exclusions.json', flush=True)
    snapshot_day = snapshot_metadata['snapshot_day'] if snapshot_metadata is not None else last_day
    connection, failures = index_history(history_directory, directory / 'history.sqlite', columns, snapshot_day)
    write_json(directory / 'history_parse_failures.json', failures)
    build_cvss(directory, connection, publication_days, first_day, last_day, history_first_day, snapshot_day)
    build_text(directory, snapshot_path, connection, columns, last_day)
    connection.close()
    (directory / 'history.sqlite').unlink()
    daily_builder(directory, epss_directory, identifiers, first_day, last_day, allowed_missing_days)
    raw_sources = {}
    for path in (kev_path, reports_path, patch_dates_path, provenance_path):
        raw_sources[str(path)] = sha256_file(path)
    if snapshot_metadata is None:
        raw_sources[str(snapshot_path)] = sha256_file(snapshot_path)
    else:
        for source in snapshot_metadata['feeds']:
            raw_sources[source['file']] = source['sha256']
        (directory / 'snapshot_records.jsonl').write_bytes(snapshot_path.read_bytes())
    raw_sources.update(archive_digests)
    write_json(directory / 'raw_sources.json', raw_sources)
    return write_manifest(directory, first_day, last_day, provenance_path, snapshot_metadata)


def build_cvss(directory, connection, publication_days, first_day, last_day, history_first_day, snapshot_day=None):
    cursor = connection.execute('SELECT column_id, created, event_name, details FROM events ORDER BY column_id, created DESC, change_id DESC')
    pending = next(cursor, None)
    score_rows = []
    trust_days = []
    origin_flags = []
    with (directory / 'snapshot_vectors.jsonl').open() as snapshot_file, (directory / 'cvss_vectors.jsonl').open('w') as vector_file:
        for column, line in enumerate(snapshot_file):
            snapshot_vectors = Counter()
            for key in json.loads(line):
                snapshot_vectors[tuple(key)] += 1
            events = []
            while pending is not None and pending[0] == column:
                events.append({'created': pending[1], 'event_name': pending[2], 'details': json.loads(pending[3])})
                pending = next(cursor, None)
            points, vector_points, trust_day, has_origin = reconstruct_cve(int(publication_days[column]), snapshot_vectors, events, first_day, last_day, history_first_day, snapshot_day)
            for event_day, scores in points:
                score_rows.append((column, event_day, *scores))
            for event_day, vectors in vector_points:
                vector_file.write(json.dumps([column, event_day, list(vectors)]) + '\n')
            trust_days.append(trust_day)
            origin_flags.append(has_origin)
    score_points = np.array(score_rows, dtype=np.int32)
    order = np.lexsort((score_points[:, 0], score_points[:, 1]))
    np.savez_compressed(directory / 'cvss.npz', columns=score_points[order, 0], days=score_points[order, 1], scores=score_points[order, 2:].astype(np.int16))
    np.savez(directory / 'cvss_trust.npz', trust_days=np.array(trust_days, dtype=np.int32), received=np.array(origin_flags))

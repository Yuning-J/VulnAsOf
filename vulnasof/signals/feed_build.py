"""Build schema-3 releases entirely from public feeds and status history."""
import json
from pathlib import Path
import shutil
import tempfile

from vulnasof.signals.build import build_release
from vulnasof.signals.daily import build_daily
from vulnasof.signals.files import write_json
from vulnasof.sources.nvd_feeds import build_snapshot
from vulnasof.sources.rejections import classify_rejections
from vulnasof.sources.validation import utc_day


def select_snapshot(source_path, selected_path, decisions, last_day, include_rejected, catalogue_first_day=None):
    rejection_days = {}
    pauses = []
    with source_path.open() as source_file, selected_path.open('w') as selected_file:
        for line in source_file:
            record = json.loads(line)
            if utc_day(record['published']) > last_day:
                continue
            if catalogue_first_day is not None and utc_day(record['published']) < catalogue_first_day:
                continue
            if record['nvd_status'] == 'Rejected':
                decision = decisions[record['cve_id']]
                if not include_rejected or decision['classification'] != 'public_before_rejection':
                    continue
                rejection_days[record['cve_id']] = decision['rejected_day']
                for retired_day, resumed_day in decision['pauses']:
                    pauses.append([record['cve_id'], retired_day, resumed_day])
            selected_file.write(line)
    return rejection_days, pauses


def build_feed_release(directory, feeds, history, epss, kev, reports, patches, provenance,
                       first_day, last_day, history_first_day, evidence_last_day, missing_days, include_rejected=True,
                       catalogue_first_day=None, *, daily_builder=build_daily):
    """Refuse incomplete windows and admit only positively classified public CVEs."""
    directory.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory.parent) as staging_name:
        staging = Path(staging_name)
        source_path = staging / 'source.jsonl'
        metadata = build_snapshot(feeds, source_path, staging / 'snapshot.sqlite')
        return build_status_release(directory, source_path, metadata, history, epss, kev, reports, patches, provenance,
                                    first_day, last_day, history_first_day, evidence_last_day, missing_days, include_rejected,
                                    catalogue_first_day, daily_builder=daily_builder)


def build_status_release(directory, source_path, metadata, history, epss, kev, reports, patches, provenance,
                         first_day, last_day, history_first_day, evidence_last_day, missing_days, include_rejected,
                         catalogue_first_day=None, *, daily_builder=build_daily):
    """Select a universe from a snapshot built here, preserving its feed provenance."""
    if last_day > metadata['last_complete_day']:
        raise ValueError('Requested window ends after the last complete UTC snapshot day')
    metadata = dict(metadata)
    directory.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory.parent) as staging_name:
        staging = Path(staging_name)
        decisions = classify_rejections(source_path, history, staging / 'rejections')
        selected_path = staging / 'selected.jsonl'
        rejection_days, pauses = select_snapshot(source_path, selected_path, decisions, last_day, include_rejected,
                                                catalogue_first_day)
        metadata['include_rejected'] = include_rejected
        if pauses:
            metadata['rejection_pauses'] = pauses
        digest = build_release(directory, selected_path, history, epss, kev, reports, patches, provenance,
                               first_day, last_day, history_first_day, evidence_last_day, missing_days,
                               snapshot_metadata=metadata, rejection_days=rejection_days, daily_builder=daily_builder)
        for path in (staging / 'rejections').iterdir():
            shutil.copyfile(path, directory.parent / (directory.name + '_' + path.name))
        write_json(directory.parent / (directory.name + '_snapshot_metadata.json'), metadata)
    return digest

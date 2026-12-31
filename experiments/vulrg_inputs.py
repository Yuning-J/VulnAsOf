"""Offline acquisition of the fixed replay's dated exploit-code signals."""
from datetime import date
import json
from pathlib import Path
import sqlite3

import numpy as np

from vulnasof.signals.files import sha256_file
from vulnasof.sources.validation import cve_identifier, utc_day


def pin(path, expected, pins):
    checksum = sha256_file(path)
    if checksum != expected:
        raise ValueError('Source checksum mismatch: ' + str(path))
    pins[str(path)] = checksum


def evidence_dates(reader, pins):
    """Read source observations, without the label extension's rejection filter.

    Signals remain usable before a later rejection. The replay's dated status
    gate determines which CVEs may compete on each day.
    """
    provenance = json.loads((reader.directory / 'evidence_sources.json').read_text())
    cutoff = reader.manifest['last_day']
    by_identifier = {}
    observations = []
    adp_path = Path('results/evidence/adp_first_signals.json')
    pin(adp_path, provenance['adp']['cache_sha256'], pins)
    for identifier, signals in json.loads(adp_path.read_text()).items():
        if 'poc_or_active' in signals:
            observations.append((identifier, signals['poc_or_active']['day'], 'adp_poc_or_active'))
    msrc_path = Path('results/evidence/msrc_observations.json')
    artifacts_path = Path('results/evidence/artifacts.json')
    pins[str(artifacts_path)] = sha256_file(artifacts_path)
    expected_msrc = json.loads(artifacts_path.read_text())['files']['msrc_observations.json']
    pin(msrc_path, expected_msrc, pins)
    for observation in json.loads(msrc_path.read_text()):
        if observation['day']:
            observations.append((observation['cve'], observation['day'], 'msrc'))
    database = Path(provenance['inthewild']['path'])
    pin(database, provenance['inthewild']['sha256'], pins)
    connection = sqlite3.connect('file:' + str(database.resolve()) + '?mode=ro&immutable=1', uri=True)
    exclusions = []
    try:
        for identifier, timestamp, kind in connection.execute(
                "SELECT id,timeStamp,type FROM exploits WHERE type IN ('exploit','exploitation')"):
            try:
                cve_identifier(identifier)
                day = utc_day(timestamp)
            except ValueError as error:
                exclusions.append([identifier, timestamp, str(error)])
                continue
            observations.append((identifier, day, 'inthewild_' + kind))
    finally:
        connection.close()
    for column, day in enumerate(reader.listings):
        if day > 0:
            observations.append((str(reader.catalog['identifiers'][column]), int(day), 'kev'))
    source_counts = {}
    for identifier, day, source in observations:
        if not 0 < day <= cutoff:
            continue
        by_identifier[identifier] = min(day, by_identifier.get(identifier, day))
        source_counts[source] = source_counts.get(source, 0) + 1
    days = np.zeros(len(reader.listings), dtype=np.int32)
    for column, identifier in enumerate(reader.catalog['identifiers']):
        days[column] = by_identifier.get(str(identifier), 0)
    metadata = {'source_observations': source_counts, 'catalogue_with_signal': int(np.count_nonzero(days)),
                'inthewild_exclusions': exclusions,
                'cutoff': date.fromordinal(cutoff).isoformat(),
                'inthewild_archive_end': provenance['inthewild']['cutoff'],
                'clock': 'ADP first public commit; inthewild timestamp; MSRC existing dated flag reconstruction; KEV dateAdded',
                'project_zero': 'Excluded: not an input requested for this rule'}
    return days, metadata

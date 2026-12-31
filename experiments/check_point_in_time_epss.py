"""Verify the full daily arrays and count large raw-file omissions."""
from collections import Counter
from datetime import date
import gzip
import json

import numpy as np

from experiments.build_point_in_time_epss import DESTINATION, PARENT
from experiments.stage4_common import ARCHIVE, EXTERNAL
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.signals.reader import SignalReader


def raw_row_count(day, raw_pins):
    path = EXTERNAL / 'epss_daily' / f'epss_scores-{date.fromordinal(day)}.csv.gz'
    if sha256_file(path) != raw_pins[str(path)]:
        raise ValueError(f'EPSS source digest mismatch: {path}')
    with gzip.open(path, 'rb') as stream:
        return sum(bool(line.strip()) and not line.startswith(b'#') for line in stream) - 1


def main():
    release = DESTINATION / 'release'
    reader = SignalReader(release)
    old_epss = np.load(PARENT / 'epss.npy', mmap_mode='r', allow_pickle=False)
    old_lev = np.load(PARENT / 'lev.npy', mmap_mode='r', allow_pickle=False)
    metadata_identical = (PARENT / 'epss_metadata.json').read_bytes() == (release / 'epss_metadata.json').read_bytes()
    if not metadata_identical or old_epss.shape != reader.epss.shape or old_lev.shape != reader.lev.shape:
        raise ValueError('Daily metadata or array shape differs')
    audit = json.loads((ARCHIVE / 'epss_presence_audit.json').read_text())
    absence_path = ARCHIVE / 'epss_absence.json'
    if (audit['release_manifest_sha256'] != reader.manifest['point_in_time_epss']['parent_manifest_sha256']
            or sha256_file(absence_path) != audit['absence_sha256']):
        raise ValueError('Archived absence audit does not match the parent release')
    absences = json.loads(absence_path.read_text())
    raw_pins = json.loads((release / 'raw_sources.json').read_text())
    epss_changes = Counter()
    lev_changes = Counter()
    large_omissions = []
    previous_source_row = None
    for row, observation in enumerate(reader.epss_metadata):
        day = observation['day']
        calendar_day = date.fromordinal(day)
        changed = np.flatnonzero(old_epss[row].view(np.uint32) != reader.epss[row].view(np.uint32))
        expected = absences.pop(str(day), [])
        if not np.array_equal(changed, expected) or np.any(reader.epss[row, changed] != -1):
            raise ValueError(f'EPSS equivalence failed on {calendar_day}')
        epss_changes[calendar_day.year] += len(changed)
        lev_changes[calendar_day.year] += int(np.count_nonzero(
            old_lev[row].view(np.uint64) != reader.lev[row].view(np.uint64)))
        if day != observation['source_day']:
            continue
        if previous_source_row is not None:
            omitted = (reader.epss[previous_source_row] >= 0) & (reader.epss[row] == -1)
            columns = np.flatnonzero(omitted)
            visible = (reader.catalog['published'][columns] <= day) & (
                (reader.rejections[columns] == 0) | (day < reader.rejections[columns]))
            for column, retired_day, resumed_day in reader.rejection_pauses:
                if retired_day <= day < resumed_day:
                    visible &= columns != column
            count = int(visible.sum())
            if count > 100:
                previous_day = reader.epss_metadata[previous_source_row]['day']
                large_omissions.append({'date': calendar_day.isoformat(), 'rows': raw_row_count(day, raw_pins),
                                        'previous_date': date.fromordinal(previous_day).isoformat(),
                                        'previous_rows': raw_row_count(previous_day, raw_pins),
                                        'omitted_visible': count, 'model_version': observation['model_version']})
        previous_source_row = row
    if absences:
        raise ValueError('Archived absence audit contains days outside the release')
    write_json(DESTINATION / 'equivalence.json', {'manifest_sha256': reader.digest, 'shape': reader.epss.shape,
        'absence_sha256': audit['absence_sha256'], 'metadata_byte_identical': metadata_identical,
        'epss_changed_cells_by_year': dict(epss_changes), 'lev_changed_cells_by_year': dict(lev_changes),
        'large_omissions': large_omissions})


if __name__ == '__main__':
    main()

"""Construct daily EPSS and LEV with sequential, bounded-memory NumPy writes."""
from datetime import date

import numpy as np
import pandas as pd

from vulnasof.signals.files import write_json
from vulnasof.sources.epss import read_epss


def write_array_header(archive_file, shape, dtype):
    """Write a public NumPy 1.0 header for subsequent contiguous row writes."""
    np.lib.format.write_array_header_1_0(archive_file, {
        'descr': np.lib.format.dtype_to_descr(np.dtype(dtype)), 'fortran_order': False, 'shape': shape})


def build_daily(directory, epss_directory, identifiers, first_day, last_day, allowed_missing_days):
    """Write file-day EPSS, cumulative LEV and source metadata for the window."""
    shape = (last_day - first_day + 1, len(identifiers))
    identifier_index = pd.Index(identifiers)
    completed_product = np.ones(shape[1])
    observed = np.zeros(shape[1], dtype=bool)
    latest_scores = np.full(shape[1], -1.0)
    open_columns = np.empty(0, dtype=np.intp)
    metadata = []
    source_day = 0
    model_version = 'not-stated'
    with (directory / 'epss.npy').open('wb') as epss_file, (directory / 'lev.npy').open('wb') as lev_file:
        write_array_header(epss_file, shape, np.float32)
        write_array_header(lev_file, shape, np.float64)
        for row, current_day in enumerate(range(first_day, last_day + 1)):
            path = epss_directory / f'epss_scores-{date.fromordinal(current_day)}.csv.gz'
            if path.exists():
                if source_day:
                    duration = min(current_day - source_day, 30)
                    completed_product[open_columns] *= 1 - latest_scores[open_columns] * duration / 30
                cve_ids, scores, model_version = read_epss(path, current_day)
                positions = identifier_index.get_indexer(cve_ids)
                known = positions >= 0
                open_columns = positions[known]
                observed[open_columns] = True
                latest_scores.fill(-1.0)
                latest_scores[open_columns] = scores[known]
                source_day = current_day
            elif current_day not in allowed_missing_days or source_day == 0:
                raise ValueError(f'Unexpected missing EPSS day: {date.fromordinal(current_day)}')
            epss_file.write(latest_scores.astype(np.float32).tobytes())
            lev_scores = np.full(shape[1], -1.0)
            lev_scores[observed] = 1 - completed_product[observed]
            duration = min(current_day - source_day + 1, 30)
            lev_scores[open_columns] = 1 - completed_product[open_columns] * (
                1 - latest_scores[open_columns] * duration / 30)
            lev_file.write(lev_scores.tobytes())
            metadata.append({'day': current_day, 'source_day': source_day, 'model_version': model_version})
            if row % 100 == 0:
                epss_file.flush()
                lev_file.flush()
                print(f'EPSS day {row + 1}/{shape[0]}', flush=True)
    write_json(directory / 'epss_metadata.json', metadata)

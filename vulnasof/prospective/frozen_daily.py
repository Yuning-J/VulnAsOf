"""Daily EPSS and LEV rules for the first prospective freeze."""
from datetime import date

import numpy as np
import pandas as pd

from vulnasof.signals.daily import write_array_header
from vulnasof.signals.files import write_json
from vulnasof.sources.epss import read_epss


def build_frozen_daily(directory, epss_directory, identifiers, first_day, last_day, allowed_missing_days):
    """Carry each CVE's score and open LEV window until it is next listed."""
    shape = (last_day - first_day + 1, len(identifiers))
    identifier_index = pd.Index(identifiers)
    last_listed_days = np.zeros(shape[1], dtype=np.int32)
    completed_product = np.ones(shape[1])
    latest_scores = np.full(shape[1], -1.0)
    metadata = []
    source_day = 0
    model_version = 'not-stated'
    with (directory / 'epss.npy').open('wb') as epss_file, (directory / 'lev.npy').open('wb') as lev_file:
        write_array_header(epss_file, shape, np.float32)
        write_array_header(lev_file, shape, np.float64)
        for row, current_day in enumerate(range(first_day, last_day + 1)):
            path = epss_directory / f'epss_scores-{date.fromordinal(current_day)}.csv.gz'
            if path.exists():
                cve_ids, scores, model_version = read_epss(path, current_day)
                positions = identifier_index.get_indexer(cve_ids)
                known = positions >= 0
                current_columns = positions[known]
                earlier_columns = current_columns[last_listed_days[current_columns] > 0]
                duration = np.minimum(current_day - last_listed_days[earlier_columns], 30)
                completed_product[earlier_columns] *= 1 - latest_scores[earlier_columns] * duration / 30
                last_listed_days[current_columns] = current_day
                latest_scores[current_columns] = scores[known]
                source_day = current_day
            elif current_day not in allowed_missing_days or source_day == 0:
                raise ValueError(f'Unexpected missing EPSS day: {date.fromordinal(current_day)}')
            epss_file.write(latest_scores.astype(np.float32).tobytes())
            observed = last_listed_days > 0
            lev_scores = np.full(shape[1], -1.0)
            duration = np.minimum(current_day - last_listed_days[observed] + 1, 30)
            lev_scores[observed] = 1 - completed_product[observed] * (1 - latest_scores[observed] * duration / 30)
            lev_file.write(lev_scores.tobytes())
            metadata.append({'day': current_day, 'source_day': source_day, 'model_version': model_version})
            if row % 100 == 0:
                epss_file.flush()
                lev_file.flush()
                print(f'EPSS day {row + 1}/{shape[0]}', flush=True)
    write_json(directory / 'epss_metadata.json', metadata)

"""Read the three FIRST EPSS CSV formats without inferring model versions."""
import gzip

import numpy as np
import pandas as pd

from vulnasof.sources.validation import utc_day


def read_epss(path, expected_day):
    model_version = 'not-stated'
    with gzip.open(path, 'rt') as score_file:
        header = score_file.readline().strip()
        if header.startswith('#'):
            metadata = {}
            for field in header.lstrip('#').split(','):
                field_name, field_value = field.split(':', 1)
                metadata[field_name.strip()] = field_value.strip()
            model_version = metadata['model_version']
            if utc_day(metadata['score_date']) != expected_day:
                raise ValueError(f'EPSS date differs from filename: {path}')
            header = score_file.readline().strip()
        if header not in ('cve,epss', 'cve,epss,percentile'):
            raise ValueError(f'Unexpected EPSS header: {header!r}')
    frame = pd.read_csv(path, comment='#', dtype={'cve': str, 'epss': np.float64})
    if not frame['cve'].str.fullmatch(r'CVE-\d{4}-\d{4,}').all() or frame['cve'].duplicated().any():
        raise ValueError(f'Invalid or duplicate EPSS identifiers: {path}')
    scores = frame['epss'].to_numpy()
    if not np.all(np.isfinite(scores) & (scores >= 0) & (scores <= 1)):
        raise ValueError(f'Invalid EPSS scores: {path}')
    if 'percentile' in frame and not frame['percentile'].between(0, 1).all():
        raise ValueError(f'Invalid EPSS percentiles: {path}')
    return frame['cve'], scores, model_version

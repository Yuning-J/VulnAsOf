"""Hand-built released point files for attacker-preference boundary tests."""
import json
from pathlib import Path

import numpy as np

from vulnasof.matching.dictionary import ProductDictionary
from support.builders import sample_vector
from support.product_builders import configuration


def preference_release(root, truncate_at=None):
    """Two publications, a delayed vector/CWE/product and a future dictionary name."""
    root = Path(root)
    root.mkdir(exist_ok=True)
    points = {
        'configurations': [(0, 100, configuration('one')), (0, 102, configuration('two')), (1, 101, configuration('one'))],
        'affected_products': [(0, 100, []), (0, 103, [{'affected': {'vendor': 'Vendor', 'product': 'New', 'defaultStatus': 'affected'}}]), (1, 101, [])],
        'cvss_vectors': [(0, 100, []), (0, 101, [[1, '3.1', sample_vector()]]), (1, 101, [])],
        'cwes': [(0, 100, None), (0, 101, ['CWE-79']), (1, 101, ['CWE-9999'])],
    }
    for name, rows in points.items():
        with (root / (name + '.jsonl')).open('w') as handle:
            for column, day, value in rows:
                if truncate_at is None or day <= truncate_at:
                    handle.write(json.dumps([column, day, value]) + '\n')
    catalog = {'identifiers': np.array(['CVE-2024-0001', 'CVE-2024-0002']), 'published': np.array([100, 101])}
    entries = [(('a', 'vendor', 'one'), 90), (('a', 'vendor', 'two'), 102), (('h', 'vendor', 'new'), 104)]
    if truncate_at is not None:
        available = []
        for triple, created in entries:
            if created <= truncate_at:
                available.append((triple, created))
        entries = available
    return catalog, ProductDictionary(entries)

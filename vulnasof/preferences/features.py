"""Fixed, label-free projections of released decision-day facts."""
from vulnasof.asof.vectors import base_score

CVSS_METRICS = (('AV', 'N', 'network'), ('AC', 'L', 'complexity_low'),
                ('PR', 'N', 'privileges_none'), ('UI', 'N', 'interaction_none'),
                ('S', 'C', 'scope_changed'))
CWE_GROUPS = (
    ('injection', (74, 75, 76, 77, 78, 79, 80, 83, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 113, 116, 117, 134, 564, 643, 652, 917, 943, 1236, 1336)),
    ('memory_safety', (119, 120, 121, 122, 123, 124, 125, 126, 127, 131, 170, 190, 191, 195, 196, 197, 415, 416, 457, 476, 590, 680, 681, 682, 786, 787, 788, 789, 805, 824, 825, 843)),
    ('authentication_authorisation', (269, 276, 284, 285, 286, 287, 288, 290, 294, 295, 306, 307, 308, 309, 311, 312, 319, 320, 321, 322, 326, 327, 328, 330, 347, 352, 384, 425, 441, 522, 523, 521, 613, 620, 639, 640, 798, 862, 863, 922, 1244)),
    ('path_file', (22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 59, 61, 73, 434, 552, 610, 611, 641, 642, 646, 829)),
    ('deserialisation', (502, 915)),
)


def feature_names():
    """Return the stable schema-1 vector order; only vendor activity is continuous."""
    names = []
    for metric, target, name in CVSS_METRICS:
        names.extend(('cvss3_' + name, 'cvss3_' + name + '_missing'))
    names.extend(('product_os', 'product_hardware', 'product_application', 'product_missing', 'perimeter_product'))
    for name, identifiers in CWE_GROUPS:
        names.append('cwe_' + name)
    names.extend(('cwe_other', 'cwe_missing', 'vendor_activity'))
    return names


def vector_rank(vector):
    classification, version, text = vector
    return (classification, -base_score(version, text), -float(version), text)


def cvss_features(vectors):
    """Primary scorer class first: NIST, CNA, CISA; maximum v3 score within class.

    The release retains scorer classes, not original Primary/Secondary flags.
    The replay retains NIST/CNA/CISA classes; NIST is the primary class here.
    Within a class, ties prefer v3.1 then lexical vector text.
    """
    candidates = []
    for vector in vectors or ():
        if vector[1] in ('3.0', '3.1'):
            candidates.append(vector)
    metrics = {}
    if candidates:
        selected = min(candidates, key=vector_rank)
        for component in selected[2].split('/')[1:]:
            key, value = component.split(':')
            metrics[key] = value
    values = []
    for metric, target, name in CVSS_METRICS:
        value = metrics.get(metric)
        values.extend((None if value is None else int(value == target), int(value is None)))
    return values


def cwe_features(identifiers):
    """Multi-hot fixed ID mapping, other for unmapped IDs, nulls when absent."""
    numbers = set()
    for identifier in identifiers or ():
        if identifier.startswith('CWE-') and identifier[4:].isdigit():
            numbers.add(int(identifier[4:]))
    if not numbers:
        return [None] * (len(CWE_GROUPS) + 1) + [1]
    values = []
    mapped = set()
    for name, members in CWE_GROUPS:
        values.append(int(bool(numbers.intersection(members))))
        mapped.update(members)
    values.extend((int(bool(numbers - mapped)), 0))
    return values


def project_features(vectors, cwes, products, perimeter):
    """Return 22 raw values and sorted matched vendor names, without imputation."""
    values = cvss_features(vectors)
    parts = set()
    vendors = set()
    for part, vendor, product in products:
        parts.add(part)
        vendors.add(vendor)
    for part in ('o', 'h', 'a'):
        values.append(int(part in parts) if products else None)
    values.extend((int(not products), int(bool(products & perimeter)) if products else None))
    values.extend(cwe_features(cwes))
    return tuple(values), tuple(sorted(vendors))

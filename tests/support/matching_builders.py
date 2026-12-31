"""Small dated product records for matching tests."""
from vulnasof.matching.records import ProductRecord


def matching_record(configurations=None, affected=None, pauses=None):
    if configurations is None:
        configurations = [(1, frozenset()), (10, frozenset({('a', 'microsoft', 'widget')}))]
    if affected is None:
        affected = [(1, (('Microsoft Corporation', 'Widget'),))]
    return ProductRecord(0, 'CVE-2024-0001', 1, configurations, affected, 0, pauses or [], 10, 9)

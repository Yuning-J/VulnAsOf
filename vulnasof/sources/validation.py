"""Shared validation at the raw-file boundary."""
from datetime import datetime, timezone
import re


def cve_identifier(value):
    if not isinstance(value, str) or re.fullmatch(r'CVE-\d{4}-\d{4,}', value) is None:
        raise ValueError(f'Invalid CVE identifier: {value!r}')
    return value


def utc_day(value):
    timestamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc).date().toordinal()

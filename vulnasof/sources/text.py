"""Validate English descriptions and flattened CWE assignments at source boundaries."""
import json
import re

from vulnasof.sources.validation import cve_identifier, utc_day


def cwe_values(value):
    """Read identifiers from source-prefixed or newline-separated history values."""
    if not isinstance(value, str):
        raise ValueError('CWE history value must be text')
    identifiers = re.findall(r'(?<![\w-])(?:CWE-\d+|NVD-CWE-(?:Other|noinfo))(?![\w-])', value)
    if not identifiers:
        raise ValueError(f'Unrecognized CWE history value: {value!r}')
    assignments = set()
    for identifier in identifiers:
        if identifier.startswith('CWE-'):
            assignments.add(identifier)
    return sorted(assignments)


def cwe_source(value, source_identifier):
    """Use an explicit display-name prefix, otherwise the event source identifier."""
    prefix = re.split(r'(?:NVD-)?CWE-', value, maxsplit=1)[0].strip().rstrip(':')
    source = prefix or source_identifier
    if source == 'NIST':
        return 'nvd@nist.gov'
    if source == 'CISA-ADP':
        return '134c704f-9b21-4f2e-91b3-4a467353bcc0'
    return source


def parse_text_details(change):
    """Normalize English text/CWE transitions, retaining malformed details as failures."""
    details = []
    for detail in change.get('details', []):
        if detail['type'] not in ('Description', 'CWE'):
            continue
        if detail.get('lang', 'en') != 'en':
            continue
        normalized = {'kind': detail['type'], 'action': detail.get('action'), 'old': None, 'new': None, 'bad': False}
        if normalized['action'] not in ('Added', 'Changed', 'Removed'):
            normalized['bad'] = True
        for side in ('old', 'new'):
            value = detail.get(side + 'Value')
            if value is None:
                continue
            if not isinstance(value, str):
                normalized['bad'] = True
                continue
            if detail['type'] == 'Description':
                normalized[side] = value
            else:
                try:
                    normalized[side] = cwe_values(value)
                    normalized[side + '_source'] = cwe_source(value, change['sourceIdentifier'])
                except ValueError:
                    normalized['bad'] = True
        details.append(normalized)
    return details


def read_snapshot_text(path, last_day):
    """Yield identifier, publication day, English text and distinct sorted CWE IDs.

    Missing English text is the empty string. Conflicting English descriptions
    are rejected because selecting one would discard an undated source fact.
    """
    with path.open() as snapshot_file:
        for line in snapshot_file:
            record = json.loads(line)
            identifier = cve_identifier(record['cve_id'])
            published_day = utc_day(record['published'])
            descriptions = set()
            for description in record.get('descriptions', []):
                if description['lang'] == 'en':
                    if not isinstance(description['value'], str):
                        raise ValueError(f'Invalid English description: {identifier}')
                    descriptions.add(description['value'])
            if len(descriptions) > 1:
                raise ValueError(f'Conflicting English descriptions: {identifier}')
            text = next(iter(descriptions), '')
            cwes = set()
            for cwe in record.get('cwe_ids', []):
                if not isinstance(cwe, str) or re.fullmatch(r'CWE-\d+|NVD-CWE-(?:Other|noinfo)', cwe) is None:
                    raise ValueError(f'Invalid snapshot CWE: {identifier} {cwe!r}')
                if cwe.startswith('CWE-'):
                    cwes.add(cwe)
            if published_day <= last_day:
                yield identifier, published_day, text, sorted(cwes)

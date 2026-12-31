"""Parse NVD product trees and opaque CVE Program affected-change notices."""
import json
import re

from vulnasof.sources.products import cpe_product


def canonical_key(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def canonical_node(operator, negate, children, matches):
    if operator not in ('AND', 'OR') or not isinstance(negate, bool):
        raise ValueError('Invalid configuration operator or negation')
    return {'operator': operator, 'negate': negate,
            'children': sorted(children, key=canonical_key), 'matches': sorted(matches, key=canonical_key)}


def canonical_criteria(criteria):
    """Escape literal punctuation consistently without changing CPE wildcards.

    History sometimes emits plain parentheses, plus signs or slashes where feeds
    use their escaped formatted-string spellings. Existing escapes stay intact,
    including literal wildcard and hyphen escapes.
    """
    if re.search(r'[^\w:.*?\\_-]', criteria) is None:
        return criteria
    characters = []
    escaped = False
    for character in criteria:
        if escaped:
            characters.append(character)
            escaped = False
        elif character == '\\':
            characters.append(character)
            escaped = True
        elif character.isalnum() or character in '-_.*?:':
            characters.append(character)
        else:
            characters.append('\\' + character)
    return ''.join(characters)


def parse_match(criteria, vulnerable, bounds):
    cpe_product(criteria)
    criteria = canonical_criteria(criteria)
    product = cpe_product(criteria)
    if not isinstance(vulnerable, bool):
        raise ValueError('CPE vulnerable flag must be boolean')
    match = {'criteria': criteria, 'vulnerable': vulnerable, 'product': list(product)}
    for field, version in bounds.items():
        if field not in ('versionStartIncluding', 'versionStartExcluding', 'versionEndIncluding', 'versionEndExcluding') or not isinstance(version, str):
            raise ValueError('Invalid CPE version bound')
        match[field] = version
    return match


def parse_feed_node(node):
    children = []
    matches = []
    for child in node.get('nodes', []) + node.get('children', []):
        children.append(parse_feed_node(child))
    for match in node.get('cpeMatch', []):
        bounds = {}
        for field in ('versionStartIncluding', 'versionStartExcluding', 'versionEndIncluding', 'versionEndExcluding'):
            if field in match:
                bounds[field] = match[field]
        matches.append(parse_match(match['criteria'], match['vulnerable'], bounds))
    return canonical_node(node['operator'], node.get('negate', False), children, matches)


def parse_feed_configurations(configurations):
    """Canonical roots retain logic, negation, vulnerable flags and version bounds."""
    if not isinstance(configurations, list):
        raise ValueError('Configurations must be a list')
    roots = []
    for configuration in configurations:
        if 'operator' in configuration:
            roots.append(parse_feed_node(configuration))
        else:
            if set(configuration) != {'nodes'}:
                raise ValueError('Unexpected configuration wrapper')
            for node in configuration['nodes']:
                roots.append(parse_feed_node(node))
    return sorted(roots, key=canonical_key)


def parse_history_match(text):
    vulnerable = text.startswith('*')
    if vulnerable:
        text = text[1:]
    criteria, separator, suffix = text.partition(' versions ')
    bounds = {}
    if separator:
        pattern = r'(?:(?:from \((including|excluding)\) (.+?))(?: up to |$))?(?:up to )?(?:\((including|excluding)\) (.+))?'
        match = re.fullmatch(pattern, suffix)
        if match is None or not any(match.groups()):
            raise ValueError(f'Unrecognized version range: {suffix}')
        start_kind, start_version, end_kind, end_version = match.groups()
        if start_kind:
            bounds['versionStart' + start_kind.title()] = start_version
        if end_kind:
            bounds['versionEnd' + end_kind.title()] = end_version
    return parse_match(criteria, vulnerable, bounds)


def freeze_history_node(node):
    children = []
    for child in node['children']:
        children.append(freeze_history_node(child))
    return canonical_node(node['operator'], node['negate'], children, node['matches'])


def parse_configuration_text(text):
    """Parse indentation-delimited AND/OR roots; reject unrecognized syntax."""
    if not isinstance(text, str):
        raise ValueError('Configuration history value must be text')
    if len(text) == 32000:
        raise ValueError('32000-character history value may be truncated')
    roots = []
    stack = []
    for line in text.splitlines():
        if not line.strip():
            continue
        indentation = len(line) - len(line.lstrip())
        token = line.strip()
        while stack and indentation <= stack[-1][0]:
            stack.pop()
        if token in ('AND', 'OR', 'NOT AND', 'NOT OR'):
            node = {'operator': token.split()[-1], 'negate': token.startswith('NOT '), 'children': [], 'matches': []}
            if stack:
                stack[-1][1]['children'].append(node)
            else:
                roots.append(node)
            stack.append((indentation, node))
        else:
            if not stack:
                raise ValueError('CPE entry without a Boolean node')
            stack[-1][1]['matches'].append(parse_history_match(token))
    configurations = []
    for root in roots:
        configurations.append(freeze_history_node(root))
    return sorted(configurations, key=canonical_key)


def parse_affected_notice(detail, identifier):
    """Notices contain a current-record link, never a recoverable product value."""
    text = detail.get('newValue', '')
    pattern = r'(New affected value received\.|Affected value (?:modified|removed)\.)\s*<a href="https://github.com/CVEProject/cvelistV5/blob/main/cves/\d{4}/[^/]+/(CVE-\d{4}-\d+)\.json">(CVE-\d{4}-\d+)</a>'
    match = re.fullmatch(pattern, text)
    if detail.get('action') != 'Added' or match is None or match[2] != identifier or match[3] != identifier:
        raise ValueError(f'Unexpected affected notice: {detail}')
    return {'kind': 'Affected', 'notice': 'received' if text.startswith('New ') else ('removed' if text.startswith('Affected value removed.') else 'modified'), 'text': text}


def parse_product_details(change):
    """Malformed configurations remain audit evidence and invalidate earlier days."""
    details = []
    for detail in change.get('details', []):
        if detail['type'] == 'Affected':
            details.append(parse_affected_notice(detail, change['cveId']))
        elif detail['type'] == 'CPE Configuration':
            normalized = {'kind': 'CPE Configuration', 'action': detail.get('action'), 'old': None, 'new': None, 'error': None}
            try:
                if normalized['action'] not in ('Added', 'Removed', 'Changed'):
                    raise ValueError('Missing or unsupported action')
                for side in ('old', 'new'):
                    if side + 'Value' in detail:
                        normalized[side] = parse_configuration_text(detail[side + 'Value'])
                if normalized['action'] in ('Added', 'Changed') and normalized['new'] is None:
                    raise ValueError('Missing new configuration')
                if normalized['action'] in ('Removed', 'Changed') and normalized['old'] is None:
                    raise ValueError('Missing old configuration')
            except ValueError as error:
                normalized['error'] = str(error)
            details.append(normalized)
    return details


def has_cpe(configurations):
    """Coverage counts any CPE, including non-vulnerable prerequisites."""
    if configurations is None:
        return False
    pending = list(configurations)
    while pending:
        node = pending.pop()
        if node['matches']:
            return True
        pending.extend(node['children'])
    return False

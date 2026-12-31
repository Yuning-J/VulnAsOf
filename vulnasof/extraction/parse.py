"""Turn a model reply into CVSS v3.1 base metrics and, when complete, a vector."""
import json
import re

from vulnasof.extraction.extracted_metrics import ExtractedMetrics

ALLOWED_VALUES = {
    'AV': ('N', 'A', 'L', 'P'), 'AC': ('L', 'H'), 'PR': ('N', 'L', 'H'), 'UI': ('N', 'R'),
    'S': ('U', 'C'), 'C': ('H', 'L', 'N'), 'I': ('H', 'L', 'N'), 'A': ('H', 'L', 'N'),
}
REASONING_BLOCK = re.compile(r'<think>.*?</think>', re.DOTALL)
WHITESPACE_RUN = re.compile(r'\s+')


def reply_object(content):
    """Return the JSON object in a reply, ignoring a reasoning block and a code fence around it."""
    text = REASONING_BLOCK.sub('', content).strip()
    start = text.find('{')
    end = text.rfind('}')
    if start < 0 or end < start:
        raise ValueError('The reply contains no JSON object')
    return json.loads(text[start:end + 1])


def collapse_whitespace(text):
    return WHITESPACE_RUN.sub(' ', text).strip()


def parse_extraction(content, description):
    """Read the eight metrics from a reply and check each quoted passage against the description.

    A reply that is not a JSON object yields eight unknown metrics and one problem.
    Evidence is compared after collapsing whitespace, because models reflow line breaks.
    """
    values = {}
    evidence = {}
    for metric in ALLOWED_VALUES:
        values[metric] = None
        evidence[metric] = ''
    try:
        reply = reply_object(content)
    except ValueError as unusable_reply:
        return ExtractedMetrics(values, evidence, frozenset(), (str(unusable_reply),))
    problems = []
    unverified_metrics = set()
    searchable_description = collapse_whitespace(description)
    for metric, allowed in ALLOWED_VALUES.items():
        entry = reply.get(metric) if isinstance(reply, dict) else None
        if not isinstance(entry, dict):
            problems.append(f'{metric}: missing entry')
            continue
        value = entry.get('value')
        if value == 'unknown':
            continue
        if value not in allowed:
            problems.append(f'{metric}: value {value!r} is not allowed')
            continue
        quoted = entry.get('evidence')
        values[metric] = value
        evidence[metric] = quoted if isinstance(quoted, str) else ''
        if not evidence[metric] or collapse_whitespace(evidence[metric]) not in searchable_description:
            unverified_metrics.add(metric)
    return ExtractedMetrics(values, evidence, frozenset(unverified_metrics), tuple(problems))


def vector_from_metrics(extracted, require_evidence):
    """Return the CVSS v3.1 vector when every metric is decided, otherwise None.

    With `require_evidence`, a metric whose quoted passage is not in the description
    counts as undecided.
    """
    parts = ['CVSS:3.1']
    for metric in ALLOWED_VALUES:
        value = extracted.values[metric]
        if value is None or (require_evidence and metric in extracted.unverified_metrics):
            return None
        parts.append(f'{metric}:{value}')
    return '/'.join(parts)

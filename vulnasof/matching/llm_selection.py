"""Model-facing input construction and strict evidence-backed selection parsing."""
import json
import re

from vulnasof.matching.types import Matches
from vulnasof.sources.products import cpe_product


def redact_identifiers(text):
    """Remove identifiers even when upstream descriptions contain CVE references."""
    return re.sub(r'(?<![^\W_])CVE[\s_-]*\d{4}[\s_-]*\d{4,}(?![^\W_])', '[identifier removed]', text, flags=re.I)


def cpe_name(triple):
    return 'cpe:2.3:' + ':'.join(triple) + ':*:*:*:*:*:*:*:*'


def model_input(facts, candidates):
    """Build the only model-facing fields, with deterministic identifier redaction.

    Titles are readable renderings of dated attribute names: the local dictionary
    does not supply historical title revisions, so its current titles are unsafe.
    """
    affected = []
    for vendor, product in facts.affected or ():
        affected.append({'vendor': redact_identifiers(vendor), 'product': redact_identifiers(product)})
    return {'description': redact_identifiers(facts.description or ''), 'affected': affected,
            'candidates': candidate_entries(candidates)}


def candidate_entries(candidates):
    """Render candidate attributes using the shared numbering and redaction rules."""
    entries = []
    for position, triple in enumerate(candidates, 1):
        entries.append({'id': position, 'cpe_name': redact_identifiers(cpe_name(triple)),
                        'title': redact_identifiers((triple[1] + ' ' + triple[2]).replace('_', ' ')),
                        'title_source': 'dated CPE attributes (generated)'})
    return entries


def parse_selection(content, supplied_input):
    """Accept only listed candidate IDs and verbatim nonempty source passages.

    JSON is either {"answer":"none","selections":[]} or
    {"answer":"selected","selections":[{"candidate_id":1,"evidence":"..."}]}.
    Invalid, hallucinated or unsupported selections raise ValueError.
    """
    try:
        selection = json.loads(content)
    except (ValueError, TypeError) as error:
        raise ValueError('Reply must be JSON') from error
    if not isinstance(selection, dict) or set(selection) != {'answer', 'selections'}:
        raise ValueError('Unexpected reply schema')
    choices = selection['selections']
    if not isinstance(choices, list):
        raise ValueError('Selections must be a list')
    if selection['answer'] == 'none' and not choices:
        return Matches(frozenset())
    if selection['answer'] != 'selected' or not choices:
        raise ValueError('Answer and selections disagree')
    candidates = {}
    for candidate in supplied_input['candidates']:
        candidates[candidate['id']] = candidate['cpe_name']
    passages = [supplied_input['description']]
    for entry in supplied_input['affected']:
        passages.extend((entry['vendor'], entry['product'], entry['vendor'] + ' ' + entry['product']))
    products = set()
    for choice in choices:
        if not isinstance(choice, dict) or set(choice) != {'candidate_id', 'evidence'}:
            raise ValueError('Unexpected selection schema')
        candidate_id, evidence = choice['candidate_id'], choice['evidence']
        if type(candidate_id) is not int or candidate_id not in candidates:
            raise ValueError('Candidate is not in supplied list')
        if not isinstance(evidence, str) or not evidence.strip() or not any(evidence in passage for passage in passages):
            raise ValueError('Evidence must be a nonempty verbatim source passage')
        products.add(cpe_product(candidates[candidate_id]))
    return Matches(frozenset(products))

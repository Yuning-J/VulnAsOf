"""Shared dated examples for recovery boundary tests."""
from datetime import date
import json

from vulnasof.matching.dictionary import ProductDictionary
from vulnasof.matching.llm_selection import model_input
from vulnasof.matching.recovery import RecoveryMatcher
from vulnasof.matching.recovery_types import RecoveryFacts


def day(text):
    return date.fromisoformat(text).toordinal()


def recovery_example(entries, names=(), description='', aliases=None, **settings):
    dictionary = ProductDictionary(entries)
    facts = RecoveryFacts(frozenset(), names, description, 'CVE-2024-0001')
    matcher = RecoveryMatcher(dictionary, aliases, **settings)
    return dictionary, facts, matcher


def selection_example():
    product = ('a', 'vendor', 'app')
    facts = RecoveryFacts(frozenset(), (), 'Vendor App')
    supplied = model_input(facts, (product,))
    selected = {
        'content': json.dumps({'answer': 'selected',
                               'selections': [{'candidate_id': 1, 'evidence': facts.description}]}),
        'finish_reason': 'stop',
    }
    return product, supplied, selected

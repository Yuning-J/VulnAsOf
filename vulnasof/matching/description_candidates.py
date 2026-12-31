"""Simple bounded product phrases for missing or placeholder affected names."""
import re

from vulnasof.matching.recovery_rules import usable_names
from vulnasof.matching.types import Matches


def extract_mentions(description):
    """Extract bounded leading/in/affects phrases ending at versions or verbs."""
    if not description:
        return ()
    mentions = []
    patterns = (
        r'(?:^|\bin\s+|\baffects\s+)([A-Z0-9][\w+./() -]{2,100}?)\s+(?:before|prior to|through|versions?\b|v?\d+\.\d+)',
        r'^([A-Z0-9][\w+./() -]{2,100}?)\s+(?:contains?|has|allows?|is vulnerable|suffers|is an?\b)',
        r'\bin\s+([A-Z0-9][\w+./() -]{2,80}?)(?:,|\s+(?:allows?|could|can|may|leading|due to|when|that|which)\b)',
    )
    for pattern in patterns:
        for match in re.finditer('(?=' + pattern + ')', description):
            phrase = match.group(1).strip()
            if phrase not in mentions:
                mentions.append(phrase)
    return tuple(mentions[:8])


def mention_names(mentions):
    """Try short vendor prefixes; dictionary blocking decides which are real."""
    names = []
    for mention in mentions:
        words = mention.split()
        for boundary in range(1, min(4, len(words))):
            names.append((' '.join(words[:boundary]), ' '.join(words[boundary:])))
        if len(words) == 1:
            names.append((words[0], words[0]))
    return names


class DescriptionCandidates:
    name = 'description-candidates'

    def __init__(self, recovery):
        self.recovery = recovery

    def match(self, facts, day):
        if usable_names(facts.affected):
            return self.recovery.match(facts, day)
        description = getattr(facts, 'description', None)
        names = mention_names(extract_mentions(description))
        products = self.recovery.match_names(names, day, getattr(facts, 'identifier', ''))
        return Matches(products, facts.affected is None or description is None)

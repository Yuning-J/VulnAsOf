"""Fixed vendor grouping and normalized Levenshtein product similarity."""
import re
import unicodedata


def normalize(name, vendor=False):
    """Decode CPE escapes, fold punctuation/case and trailing legal suffixes."""
    name = re.sub(r'\\(.)', r'\1', name)
    words = re.findall(r'[^\W_]+', unicodedata.normalize('NFKC', name).casefold())
    if vendor:
        while words and words[-1] in ('inc', 'incorporated', 'corp', 'corporation', 'ltd', 'limited', 'llc', 'co', 'company', 'gmbh', 'ag', 'sa', 'se', 'bv', 'ab'):
            words.pop()
    name = ''.join(words)
    if name in ('na', 'none', 'unknown', 'unspecified', 'notapplicable', 'tbd'):
        return ''
    if vendor:
        aliases = {'hewlettpackard': 'hp', 'hewlettpackardenterprise': 'hpe',
                   'internationalbusinessmachines': 'ibm', 'microsoftmsft': 'microsoft',
                   'ciscosystems': 'cisco', 'paloaltonetwork': 'paloaltonetworks',
                   'schneiderelectric': 'schneiderelectric', 'delltechnologies': 'dell'}
        return aliases.get(name, name)
    return name


def levenshtein(left, right):
    """Bit-parallel unit-cost edit distance (exact, including empty strings)."""
    if not left:
        return len(right)
    masks = {}
    for position, character in enumerate(left):
        masks[character] = masks.get(character, 0) | (1 << position)
    positive, negative, distance = ~0, 0, len(left)
    high_bit = 1 << (len(left) - 1)
    for character in right:
        equality = masks.get(character, 0)
        vertical = equality | negative
        horizontal = (((equality & positive) + positive) ^ positive) | equality
        positive_horizontal = negative | ~(horizontal | positive)
        negative_horizontal = positive & horizontal
        distance += bool(positive_horizontal & high_bit) - bool(negative_horizontal & high_bit)
        positive_horizontal = (positive_horizontal << 1) | 1
        negative_horizontal <<= 1
        positive = negative_horizontal | ~(vertical | positive_horizontal)
        negative = positive_horizontal & vertical
    return distance


def similarity(left, right):
    length = max(len(left), len(right))
    return 1 - levenshtein(left, right) / length if length else 1.0

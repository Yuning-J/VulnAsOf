"""Publication-day CNA/ADP identifier candidates and vocabulary extensions."""
from dataclasses import dataclass
import re
from urllib.parse import unquote, urlsplit

from vulnasof.matching.names import normalize
from vulnasof.matching.records import value_on
from vulnasof.sources.products import cpe_product


@dataclass
class IdentifierCandidates:
    candidates: list
    cpe_extensions: set
    package_extensions: set


def package_urls(affected):
    for field, value in affected.items():
        if re.sub(r'[^a-z]', '', field.casefold()) in ('purl', 'packageurl'):
            if isinstance(value, str):
                yield value


def purl_pair(value, vendor):
    if not value.startswith('pkg:'):
        return None
    path = re.split(r'[@?#]', value[4:], maxsplit=1)[0]
    package_type, separator, path = path.partition('/')
    if not separator or not package_type or not path:
        return None
    namespace, _, name = path.rpartition('/')
    return unquote(namespace) or vendor, unquote(name)


def repository_owner(collection, package):
    try:
        url = urlsplit(collection)
        host = url.hostname
    except ValueError:
        return ''
    if url.scheme not in ('https', 'http') or host not in ('github.com', 'gitlab.com', 'bitbucket.org'):
        return ''
    segments = url.path.strip('/').split('/')
    if len(segments) < 2 or '-' in segments or (host != 'gitlab.com' and len(segments) != 2):
        return ''
    repository = normalize(unquote(segments[-1]).removesuffix('.git'))
    if not repository or repository != normalize(package):
        return ''
    return '/'.join(map(unquote, segments[:-1]))


def package_pairs(affected):
    vendor = affected.get('vendor', '')
    package = affected.get('packageName', '')
    collection = affected.get('collectionURL', '')
    if not isinstance(collection, str):
        collection = ''
    if package.startswith('pkg:'):
        yield purl_pair(package, vendor)
    elif package.startswith('@') and '/' in package:
        yield tuple(package[1:].split('/', 1))
    elif package.count(':') == 1 and '/' not in package:
        yield tuple(package.split(':', 1))
    elif package and '/' not in package and ':' not in package:
        yield vendor, package
        owner = repository_owner(collection, package)
        if owner:
            yield owner, package
    yield purl_pair(collection, vendor)
    for value in package_urls(affected):
        yield purl_pair(value, vendor)


def applicability_criteria(nodes):
    pending = list(nodes)
    while pending:
        node = pending.pop()
        if node.get('negate') is True:
            continue
        pending.extend(node.get('nodes', ()))
        pending.extend(node.get('children', ()))
        for match in node.get('cpeMatch', ()):
            if match.get('vulnerable') is True:
                yield match.get('criteria')


def has_unescaped_wildcard(value):
    return any(match.group(1) for match in re.finditer(r'\\.|([*?])', value))


def bind_uri_attribute(value):
    """Bind a concrete legacy CPE URI attribute as a formatted-string attribute."""
    if has_unescaped_wildcard(value) or re.search(r'%(?:01|02)', value, re.I):
        return ''
    decoded = unquote(value, errors='strict')
    if not decoded or decoded in ('-', '*'):
        return ''
    return re.sub(r'([^a-zA-Z0-9._-])', r'\\\1', decoded)


def identifier_cpe_product(value):
    if not value.startswith('cpe:/'):
        return cpe_product(value)
    attributes = value[5:].split(':')
    if not 3 <= len(attributes) <= 7:
        raise ValueError('Unexpected CPE URI attribute count')
    part, vendor, product = attributes[:3]
    return part, bind_uri_attribute(vendor), bind_uri_attribute(product)


def cpe_triples(criteria):
    triples = set()
    for value in criteria:
        if not isinstance(value, str):
            continue
        try:
            triple = identifier_cpe_product(value)
        except ValueError:
            continue
        part, vendor, product = triple
        if (part in ('a', 'o', 'h') and normalize(vendor, True) and normalize(product)
                and not (has_unescaped_wildcard(vendor) or has_unescaped_wildcard(product))):
            triples.add(triple)
    return triples


def source_candidates(dictionary, day, affected_points, applicability_points):
    """Inputs are one CVE's ordered dated states in the original source formats."""
    from_affected = set()
    package_identities = set()
    for entry in value_on(affected_points, day) or ():
        affected = entry['affected']
        from_affected.update(cpe_triples(affected.get('cpes', ())))
        for pair in package_pairs(affected):
            if pair and not any(has_unescaped_wildcard(attribute) for attribute in pair):
                vendor, product = normalize(pair[0], True), normalize(pair[1])
                if vendor and product:
                    package_identities.add((vendor, product))
    from_applicability = cpe_triples(applicability_criteria(value_on(applicability_points, day) or ()))
    known_affected = dictionary.available_products(from_affected, day)
    known_applicability = dictionary.available_products(from_applicability, day)
    cpe_extensions = (from_affected | from_applicability) - (known_affected | known_applicability)
    known_packages = set()
    package_extensions = set()
    for vendor, product in package_identities:
        matches = dictionary.groups.get(vendor, {}).get(product, ())
        dated_matches = set()
        for triple, created in matches:
            if created <= day:
                dated_matches.add(triple)
        if dated_matches:
            known_packages.update(dated_matches)
        else:
            package_extensions.add((vendor, product))
    ranked = list(dict.fromkeys((*sorted(known_affected), *sorted(known_applicability), *sorted(known_packages))))
    return IdentifierCandidates(ranked, cpe_extensions, package_extensions)

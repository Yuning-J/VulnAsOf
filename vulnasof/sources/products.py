"""Provenance-verified NVD CPE extraction and combined product-index loading."""
import json

from vulnasof.signals.files import sha256_file, write_json
from vulnasof.sources.nvd_feeds import feed_paths, feed_provenance, feed_provenance_path, read_feed, timestamp
from vulnasof.sources.validation import cve_identifier
from vulnasof.sources.cve_products import normalize_product_name


def cpe_product(criteria):
    """Extract the first three CPE 2.3 attributes, respecting escaped colons."""
    attributes = []
    attribute = ''
    is_escaped = False
    for character in criteria:
        if character == ':' and not is_escaped:
            attributes.append(attribute)
            attribute = ''
        else:
            attribute += character
        if is_escaped:
            is_escaped = False
        elif character == '\\':
            is_escaped = True
    attributes.append(attribute)
    if len(attributes) != 13 or attributes[:2] != ['cpe', '2.3']:
        raise ValueError(f'Invalid CPE 2.3 criteria: {criteria!r}')
    if attributes[2] not in ('a', 'o', 'h', '*', '-'):
        raise ValueError(f'Invalid CPE part: {criteria!r}')
    return tuple(attributes[2:5])


def configuration_products(configurations):
    products = set()
    affected_products = set()
    pending_nodes = list(configurations)
    while pending_nodes:
        node = pending_nodes.pop()
        pending_nodes.extend(node.get('nodes', []))
        pending_nodes.extend(node.get('children', []))
        for match in node.get('cpeMatch', []):
            product = cpe_product(match['criteria'])
            products.add(product)
            if match['vulnerable']:
                affected_products.add(product)
    return sorted(products), sorted(affected_products)


def build_product_index(feed_directory, destination):
    """Write latest-record CPE triples for every CVE; verify every feed first.

    All criteria are retained. Only vulnerable=true criteria are eligible for
    asset placement; non-vulnerable criteria describe configuration prerequisites.
    Version bounds and configuration boolean expressions are not deployment facts.
    """
    provenance = feed_provenance(feed_directory)
    records = {}
    feeds = []
    for path in feed_paths(feed_directory):
        if path.name not in provenance:
            raise ValueError(f'Missing feed provenance: {path.name}')
        page, digest = read_feed(path, provenance[path.name])
        feeds.append({'file': path.name, 'sha256': digest, 'timestamp': page['timestamp']})
        for entry in page['vulnerabilities']:
            cve = entry['cve']
            identifier = cve_identifier(cve['id'])
            modified_at = timestamp(cve['lastModified']).isoformat()
            previous = records.get(identifier)
            if previous is not None and modified_at < previous['modified_at']:
                continue
            products, affected_products = configuration_products(cve.get('configurations', []))
            records[identifier] = {'modified_at': modified_at, 'products': products,
                                   'affected_products': affected_products}
    ordered_records = {}
    for identifier in sorted(records):
        ordered_records[identifier] = records[identifier]
    write_json(destination, {'schema_version': 1, 'feeds': feeds,
                            'provenance_sha256': sha256_file(feed_provenance_path(feed_directory)),
                            'cves': ordered_records})
    return sha256_file(destination)


def read_product_index(path, expected_digest):
    if sha256_file(path) != expected_digest:
        raise ValueError('Product index does not match pinned digest')
    index = json.loads(path.read_text())
    if index['schema_version'] not in (1, 2) or not index['feeds']:
        raise ValueError('Unsupported or empty product index')
    for identifier, record in index['cves'].items():
        cve_identifier(identifier)
        for field in ('products', 'affected_products'):
            for product in record[field]:
                if len(product) != 3 or not all(isinstance(attribute, str) and attribute for attribute in product):
                    raise ValueError(f'Invalid product triple for {identifier}')
        if not all(product in record['products'] for product in record['affected_products']):
            raise ValueError(f'Affected products missing from criteria for {identifier}')
        if index['schema_version'] == 2:
            for product in record['record_products']:
                if product['source'] not in ('cna', 'adp') or not product['versions']:
                    raise ValueError(f'Invalid record product source or versions for {identifier}')
                if not all(version['status'] == 'affected' for version in product['versions']):
                    raise ValueError(f'Non-affected record version for {identifier}')
                if product['normalized_vendor'] != normalize_product_name(product['vendor'], vendor=True):
                    raise ValueError(f'Invalid normalized vendor for {identifier}')
                if product['normalized_product'] != normalize_product_name(product['product']):
                    raise ValueError(f'Invalid normalized product for {identifier}')
    return index

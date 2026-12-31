"""Verified CVE Program CNA/ADP product records for scenario environment truth."""
import csv
import json
import re
import tarfile
import unicodedata

from vulnasof.signals.files import sha256_file
from vulnasof.sources.validation import cve_identifier


def normalize_product_name(value, *, vendor=False):
    """Fold case and punctuation; strip trailing legal vendor suffix words.

    Wildcards * and ? remain available for table patterns. This is a lossy
    scenario matching convention, not a claim that two products are equivalent.
    Original source strings remain in the index.
    """
    words = re.findall(r'[\w*?]+', unicodedata.normalize('NFKC', value).casefold().replace('_', ' '))
    if vendor:
        suffixes = ('inc', 'incorporated', 'corp', 'corporation', 'ltd', 'limited',
                    'llc', 'company', 'co', 'ag', 'gmbh', 'se', 'sa', 'ab', 'bv')
        while words and words[-1] in suffixes:
            words.pop()
    normalized = ''.join(words)
    if normalized in ('na', 'n/a', 'unknown', 'unspecified', 'notapplicable', 'none'):
        return ''
    return normalized


def verify_cve_archive(archive_path, provenance_path, expected_commit):
    entries = []
    with provenance_path.open(newline='') as provenance_file:
        for entry in csv.DictReader(provenance_file, delimiter='\t'):
            if entry['file'] == archive_path.name:
                entries.append(entry)
    if len(entries) != 1:
        raise ValueError('CVE archive requires exactly one matching provenance row')
    entry = entries[0]
    if entry['commit'] != expected_commit:
        raise ValueError('CVE archive commit does not match pinned commit')
    if archive_path.stat().st_size != int(entry['bytes']) or sha256_file(archive_path) != entry['sha256']:
        raise ValueError('CVE archive differs from provenance')
    return dict(entry, provenance_sha256=sha256_file(provenance_path))


def affected_record_products(record):
    """Keep CNA/ADP affected products and only explicitly affected versions."""
    containers = record.get('containers', {})
    sources = []
    if 'cna' in containers:
        sources.append(('cna', containers['cna']))
    for container in containers.get('adp', []):
        sources.append(('adp', container))
    products = []
    distinct = set()
    for source, container in sources:
        provider = container.get('providerMetadata', {})
        for affected in container.get('affected', []):
            versions = []
            for version in affected.get('versions', []):
                if version['status'] == 'affected':
                    versions.append(version)
            if not versions:
                continue
            vendor = affected.get('vendor', '')
            product = affected.get('product', '')
            if not isinstance(vendor, str) or not isinstance(product, str):
                raise ValueError('CVE affected vendor and product must be strings')
            entry = {'source': source, 'provider': provider.get('shortName', provider.get('orgId', '')),
                     'vendor': vendor, 'product': product,
                     'normalized_vendor': normalize_product_name(vendor, vendor=True),
                     'normalized_product': normalize_product_name(product), 'versions': versions}
            identity = json.dumps(entry, sort_keys=True, separators=(',', ':'))
            if identity not in distinct:
                distinct.add(identity)
                products.append(entry)
    return products


def archive_product_records(archive_path):
    """Stream JSON CVE records directly from a verified archive; never extract it."""
    identifiers = set()
    with tarfile.open(archive_path, mode='r|gz') as archive:
        for member in archive:
            if not member.isfile() or '/cves/' not in member.name or not member.name.endswith('.json'):
                continue
            filename = member.name.rsplit('/', 1)[-1]
            if re.fullmatch(r'CVE-\d{4}-\d+\.json', filename) is None:
                continue
            with archive.extractfile(member) as record_file:
                record = json.load(record_file)
            identifier = cve_identifier(record['cveMetadata']['cveId'])
            if filename != f'{identifier}.json':
                raise ValueError('CVE archive filename disagrees with record identifier')
            if identifier in identifiers:
                raise ValueError(f'Duplicate CVE record in archive: {identifier}')
            identifiers.add(identifier)
            yield identifier, affected_record_products(record)


def extend_product_index(index, archive_path, provenance_path, expected_commit, destination):
    """Add verified CNA/ADP facts to an already verified CPE index, in place."""
    provenance = verify_cve_archive(archive_path, provenance_path, expected_commit)
    for record in index['cves'].values():
        record['record_products'] = []
    count = 0
    for identifier, products in archive_product_records(archive_path):
        record = index['cves'].setdefault(identifier, {'modified_at': None, 'products': [], 'affected_products': []})
        record['record_products'] = products
        count += 1
        if count % 50000 == 0:
            print(f'CVE Program records {count}', flush=True)
    index['schema_version'] = 2
    index['cpe_source'] = 'cpe'
    index['cve_program'] = dict(provenance, records=count)
    with destination.open('w') as index_file:
        json.dump(index, index_file, separators=(',', ':'), allow_nan=False)
        index_file.write('\n')
    return sha256_file(destination)

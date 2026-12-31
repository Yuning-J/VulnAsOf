"""Read full CNA/ADP affected entries with their publication and update bounds."""
import json
import re
import tarfile

from vulnasof.sources.cve_products import normalize_product_name
from vulnasof.sources.products import cpe_product
from vulnasof.sources.validation import cve_identifier, utc_day


def parse_record_affected(record):
    metadata = record['cveMetadata']
    identifier = cve_identifier(metadata['cveId'])
    if 'datePublished' not in metadata:
        return identifier, None
    published_day = utc_day(metadata['datePublished'])
    updated_day = utc_day(metadata.get('dateUpdated', metadata['datePublished']))
    sources = []
    if 'cna' in record.get('containers', {}):
        sources.append(('cna', record['containers']['cna']))
    for container in record.get('containers', {}).get('adp', []):
        sources.append(('adp', container))
    products = []
    for source, container in sources:
        provider = container.get('providerMetadata', {})
        container_updated = provider.get('dateUpdated', metadata.get('dateUpdated', metadata['datePublished']))
        if container.get('affected'):
            updated_day = max(updated_day, utc_day(container_updated))
        for affected in container.get('affected', []):
            if not isinstance(affected, dict):
                raise ValueError('Affected entry must be an object')
            for field in ('vendor', 'product', 'packageName'):
                if field in affected and not isinstance(affected[field], str):
                    raise ValueError('Affected product names must be strings')
            triples = []
            cpe_errors = []
            for criteria in affected.get('cpes', []):
                try:
                    triples.append(list(cpe_product(criteria)))
                except ValueError as error:
                    cpe_errors.append({'criteria': criteria, 'error': str(error)})
            products.append({'source': source, 'provider': provider.get('orgId', ''),
                             'date_updated': container_updated, 'affected': affected, 'cpe_products': triples, 'cpe_errors': cpe_errors})
    return identifier, {'published_day': published_day, 'updated_day': updated_day, 'products': products}


def read_affected_archive(archive_path):
    """Stream records without writing or extracting archive members."""
    with tarfile.open(archive_path, 'r|gz') as archive:
        for member in archive:
            if not member.isfile() or '/cves/' not in member.name or not re.fullmatch(r'CVE-\d{4}-\d+\.json', member.name.rsplit('/', 1)[-1]):
                continue
            with archive.extractfile(member) as record_file:
                record = json.load(record_file)
            identifier, affected = parse_record_affected(record)
            if member.name.rsplit('/', 1)[-1] != identifier + '.json':
                raise ValueError('CVE archive filename disagrees with record identifier')
            yield identifier, affected


def has_affected(products):
    """Coverage requires a named product and an explicitly affected status."""
    if products is None:
        return False
    for entry in products:
        affected = entry['affected']
        is_affected = affected.get('defaultStatus') == 'affected'
        for version in affected.get('versions', []):
            if version.get('status') == 'affected':
                is_affected = True
        name = affected.get('product', affected.get('packageName', ''))
        normalized = normalize_product_name(name)
        if is_affected and (entry['cpe_products'] or (normalized and normalized not in ('*', '-', 'tbd'))):
            return True
    return False

"""Verified, compact offline inputs for the stage-2 matching experiment."""
from collections import Counter, defaultdict
from datetime import date
import csv
import gzip
import json
import tarfile
from pathlib import Path

from experiments.check_products import point_groups
from vulnasof.labels.store import read_labels
from vulnasof.matching.dictionary import ProductDictionary
from vulnasof.matching.records import ProductRecord, affected_names, vulnerable_products
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.signals.reader import SignalReader
from vulnasof.sources.products import cpe_product, configuration_products
from vulnasof.sources.nvd_feeds import timestamp

PIN = '92b2620956cf24f71ff5f2993bb5d3912d369bc014f56c375a0159e0f5007873'


def build_dictionary(archive_path, destination, cutoff):
    provenance_path = archive_path.parent / 'provenance.tsv'
    with provenance_path.open() as handle:
        provenance = list(csv.DictReader(handle, delimiter='\t'))
    if len(provenance) != 1 or provenance[0]['sha256'] != sha256_file(archive_path) or int(provenance[0]['bytes']) != archive_path.stat().st_size:
        raise ValueError('Dictionary provenance mismatch')
    entries = {}
    total, later, deprecated = 0, 0, 0
    with tarfile.open(archive_path, 'r|gz') as archive:
        for member in archive:
            if not member.isfile() or not member.name.endswith('.json'):
                continue
            with archive.extractfile(member) as handle:
                chunk = json.load(handle)
            for wrapper in chunk['products']:
                cpe = wrapper['cpe']
                total += 1
                created = date.fromisoformat(cpe['created'][:10]).toordinal()
                if created > cutoff:
                    later += 1
                    continue
                deprecated += cpe['deprecated']
                triple = cpe_product(cpe['cpeName'])
                entries[triple] = min(created, entries.get(triple, created))
            print('Dictionary chunk', member.name, flush=True)
    if total != 1880953:
        raise ValueError('Unexpected dictionary entry count')
    with (destination / 'dictionary.jsonl').open('w') as handle:
        for triple, created in sorted(entries.items()):
            handle.write(json.dumps([triple, created]) + '\n')
    write_json(destination / 'dictionary_provenance.json', {
        'source': str(archive_path), 'provenance': provenance, 'entries': total,
        'entries_created_after_cutoff_ignored': later, 'retained_deprecated_entries': deprecated,
        'product_triples': len(entries), 'cutoff': date.fromordinal(cutoff).isoformat(),
        'rule': 'Earliest creation among versions per triple; deprecations undated, retained; titles and lastModified not used.'})
    return ProductDictionary(entries)


def load_dictionary(path):
    entries = []
    with path.open() as handle:
        for line in handle:
            triple, created = json.loads(line)
            entries.append((tuple(triple), created))
    return ProductDictionary(entries)


def compact(points, projection):
    reduced = []
    previous = object()
    for day, value in points:
        projected = projection(value)
        if projected != previous:
            serialized = None if projected is None else sorted(projected)
            reduced.append([day, serialized])
            previous = projected
    return reduced


def build_records(release, destination):
    reader = SignalReader(release, PIN)
    labels = read_labels(release)
    pauses = defaultdict(list)
    for column, retired, resumed in reader.rejection_pauses:
        pauses[column].append([retired, resumed])
    with (destination / 'records.jsonl').open('w') as handle:
        for (column, configurations), (other, affected) in zip(point_groups(release / 'configurations.jsonl'), point_groups(release / 'affected_products.jsonl'), strict=True):
            if column != other:
                raise ValueError('Input column ordering differs')
            row = [column, str(reader.catalog['identifiers'][column]), int(reader.catalog['published'][column]),
                   compact(configurations, vulnerable_products), compact(affected, affected_names),
                   int(reader.rejections[column]), pauses[column], int(labels['kev'][column]), int(labels['evidence_all'][column])]
            handle.write(json.dumps(row, separators=(',', ':')) + '\n')
            if column % 50000 == 0:
                print('Reduced catalogue', column, flush=True)
    write_json(destination / 'input_provenance.json', {
        'release': str(release), 'manifest_sha256': reader.digest,
        'verified_files': reader.manifest['files'], 'first_day': reader.manifest['first_day'],
        'last_day': reader.manifest['last_day'], 'catalogue': len(reader.listings),
        'dated_configurations': 'Bounded schema-5 release; terminal target is recorded separately in truth_provenance.json.'})
    return reader.manifest['last_day']


def read_records(path, truth=None):
    with path.open() as handle:
        for line in handle:
            fields = json.loads(line)
            for points in (fields[3], fields[4]):
                for point in points:
                    if point[1] is not None:
                        names = []
                        for name in point[1]:
                            names.append(tuple(name))
                        point[1] = frozenset(names) if points is fields[3] else tuple(names)
            if truth is not None:
                fields.append(truth[fields[1]])
            yield ProductRecord(*fields)


def build_final_truth(release, destination):
    """Recover final vulnerable triples from the release-pinned terminal NVD feeds.

    Terminal truth is an evaluation target only; it never enters method facts.
    """
    manifest = json.loads((release / 'manifest.json').read_text())
    truth = {}
    for source in manifest['snapshot']['feeds']:
        path = Path(source['file'])
        if sha256_file(path) != source['sha256']:
            raise ValueError('Terminal truth feed digest mismatch')
        with gzip.open(path, 'rt') as handle:
            feed = json.load(handle)
        for wrapper in feed['vulnerabilities']:
            cve = wrapper['cve']
            previous = truth.get(cve['id'])
            modified = timestamp(cve['lastModified'])
            if previous is None or modified >= previous[0]:
                products, vulnerable = configuration_products(cve.get('configurations', []))
                truth[cve['id']] = (modified, vulnerable)
        print('Terminal truth feed', path.name, flush=True)
    with (destination / 'final_truth.jsonl').open('w') as handle:
        for identifier, (modified, products) in sorted(truth.items()):
            handle.write(json.dumps([identifier, products]) + '\n')
    write_json(destination / 'truth_provenance.json', {'rule': 'Latest lastModified record across all manifest-pinned terminal NVD feeds; vulnerable=true only.',
        'feeds': manifest['snapshot']['feeds'], 'catalogue_filter': 'Applied when joining to schema-5 catalogue.',
        'snapshot_day': manifest['snapshot']['snapshot_day'], 'truth_file_sha256': sha256_file(destination / 'final_truth.jsonl')})


def load_final_truth(path):
    truth = {}
    with path.open() as handle:
        for line in handle:
            identifier, products = json.loads(line)
            triples = set()
            for product in products:
                triples.add(tuple(product))
            truth[identifier] = frozenset(triples)
    return truth


def write_cache_checksums(destination):
    digests = {}
    for name in ('records.jsonl', 'dictionary.jsonl', 'final_truth.jsonl'):
        digests[name] = sha256_file(destination / name)
    write_json(destination / 'cache_checksums.json', {'release_manifest_sha256': PIN, 'files': digests})


def verify_cache(destination, release):
    checksums = json.loads((destination / 'cache_checksums.json').read_text())
    if sha256_file(release / 'manifest.json') != PIN or checksums['release_manifest_sha256'] != PIN:
        raise ValueError('Compact cache belongs to a different release')
    for name, digest in checksums['files'].items():
        if sha256_file(destination / name) != digest:
            raise ValueError('Compact cache changed: ' + name)


def compare_target(records_path, truth, destination):
    """Keep final-feed evaluation targets separate from cutoff-visible products."""
    counts = Counter()
    differences = []
    for record in read_records(records_path):
        counts['catalogue'] += 1
        final = truth[record.identifier]
        cutoff = record.configurations[-1][1]
        counts['terminal_has_truth'] += bool(final)
        counts['cutoff_has_truth'] += bool(cutoff)
        if cutoff != final:
            counts['different_product_sets'] += 1
            counts['different_inclusion'] += bool(cutoff) != bool(final)
            differences.append({'cve': record.identifier, 'cutoff': sorted(cutoff) if cutoff is not None else None, 'final': sorted(final)})
    write_json(destination / 'target_comparison.json', {'counts': dict(counts), 'differences': differences})

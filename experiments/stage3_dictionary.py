"""Attach actual earliest-created dictionary names to product-level kit candidates."""
from datetime import date
import gzip
import json
from pathlib import Path
import tarfile

from experiments.extraction.run_extraction import read_jsonl
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.sources.products import cpe_product

REPRESENTATIVE_NOTE = '\nEach candidate represents a (part, vendor, product) identity. Its CPE name is an actual earliest-created dictionary entry; ignore its representative version/edition attributes when deciding product identity. The affected versions are defined by the source text.\n'


def dictionary_representatives(stage2, destination):
    provenance = json.loads((stage2 / 'dictionary_provenance.json').read_text())
    archive_path = Path(provenance['source'])
    if sha256_file(archive_path) != provenance['provenance'][0]['sha256']:
        raise ValueError('Raw dictionary digest mismatch')
    representatives = {}
    with tarfile.open(archive_path, 'r|gz') as archive:
        for member in archive:
            if not member.isfile() or not member.name.endswith('.json'):
                continue
            with archive.extractfile(member) as handle:
                chunk = json.load(handle)
            for wrapper in chunk['products']:
                entry = wrapper['cpe']
                created = date.fromisoformat(entry['created'][:10]).toordinal()
                triple = cpe_product(entry['cpeName'])
                candidate = (created, entry['cpeName'])
                if triple not in representatives or candidate < representatives[triple]:
                    representatives[triple] = candidate
    with (destination / 'dictionary_representatives.jsonl').open('w') as handle:
        for triple, (created, name) in sorted(representatives.items()):
            handle.write(json.dumps([triple, created, name]) + '\n')
    return representatives, provenance['provenance'][0]['sha256']


def materialize_kit_dictionary(destination):
    """Replace wildcard display names by real dated dictionary representatives.

    Matching/retrieval is still product-level. Editorial titles are deliberately
    excluded because the archive has no historical title revisions.
    """
    kit = destination / 'llm_kit'
    representatives, source_digest = dictionary_representatives(Path('results/stage2'), destination)
    inputs = read_jsonl(kit / 'inputs.jsonl.gz')
    temporary = kit / 'inputs.representatives.jsonl.gz'
    with temporary.open('wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as handle:
        for record in inputs:
            for candidate in record['model_input']['candidates']:
                triple = cpe_product(candidate['cpe_name'])
                candidate['cpe_name'] = representatives[triple][1]
            handle.write((json.dumps(record, ensure_ascii=False) + '\n').encode())
    temporary.replace(kit / 'inputs.jsonl.gz')
    prompt = kit / 'prompt.txt'
    if REPRESENTATIVE_NOTE.strip() not in prompt.read_text():
        prompt.write_text(prompt.read_text() + REPRESENTATIVE_NOTE)
    manifest = json.loads((kit / 'manifest.json').read_text())
    manifest['dictionary_source_sha256'] = source_digest
    manifest['cpe_name_policy'] = 'Actual earliest-created dictionary entry per product triple; lexicographic CPE name tie break; version/edition attributes are representatives, not matching targets.'
    for name in manifest['files']:
        path = kit / name
        manifest['files'][name] = {'sha256': sha256_file(path), 'bytes': path.stat().st_size}
    write_json(kit / 'manifest.json', manifest)


if __name__ == '__main__':
    materialize_kit_dictionary(Path('results/stage3'))

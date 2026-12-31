"""Check source digests, denominators, candidate dates, kit scope and redaction."""
from collections import Counter, defaultdict
from datetime import date
import csv
import json
from pathlib import Path
import random
import re

from experiments.extraction.run_extraction import read_jsonl
from experiments.matching_inputs import verify_cache, PIN
from experiments.stage3_inputs import FIRST, CUTOFF, POST_RELEASE
from vulnasof.signals.files import sha256_file, write_json
from vulnasof.sources.products import cpe_product


def main():
    destination = Path('results/stage3')
    release, stage2 = Path('results/stage1b/release'), Path('results/stage2')
    verify_cache(stage2, release)
    release_manifest = json.loads((release / 'manifest.json').read_text())
    if sha256_file(release / 'descriptions.jsonl') != release_manifest['files']['descriptions.jsonl']:
        raise ValueError('Description source changed')
    settings_path = destination / 'frozen_settings.json'
    settings = json.loads(settings_path.read_text())
    metadata = {}
    with (stage2 / 'records.jsonl').open() as handle:
        for line in handle:
            fields = json.loads(line)
            metadata[fields[1]] = (fields[2], bool(fields[7]))
    if any(metadata[identifier][0] >= FIRST for identifier in settings['development_ids']):
        raise ValueError('Development contains held-out CVEs')
    dictionary = {}
    with (stage2 / 'dictionary.jsonl').open() as handle:
        for line in handle:
            triple, created = json.loads(line)
            dictionary[tuple(triple)] = created
    counts = Counter()
    all_candidate_ids = set()
    kev_candidate_ids = set()
    candidate_counts = defaultdict(Counter)
    with (destination / 'candidates.jsonl').open() as handle:
        for line in handle:
            row = json.loads(line)
            cohort_ids = all_candidate_ids if row['cohort'] == 'all' else kev_candidate_ids
            if row['cve'] in cohort_ids:
                raise ValueError('Duplicate candidate audit key')
            cohort_ids.add(row['cve'])
            candidates = row['candidates']
            true_products = set(map(tuple, row['truth']))
            recalled = set(map(tuple, candidates)) & true_products
            candidate_counts[(row['cohort'], row['year'])]['eligible'] += 1
            candidate_counts[(row['cohort'], row['year'])]['matched'] += bool(recalled)
            if len(candidates) > 20 or len(set(map(tuple, candidates))) != len(candidates):
                raise ValueError('Candidate limit/uniqueness violation')
            for triple in candidates:
                if dictionary[tuple(triple)] > metadata[row['cve']][0]:
                    raise ValueError('Future candidate')
            counts['candidate_lists'] += 1
    truth_strata = {}
    expected_kev = set()
    with (stage2 / 'final_truth.jsonl').open() as handle:
        for line in handle:
            identifier, products = json.loads(line)
            if identifier not in metadata:
                continue
            published, is_kev = metadata[identifier]
            if FIRST <= published <= CUTOFF and products:
                truth_strata.setdefault(date.fromordinal(published).year, []).append(identifier)
                if is_kev:
                    expected_kev.add(identifier)
    generator = random.Random(20261122)
    expected_all = set()
    for year in sorted(truth_strata):
        expected_all.update(generator.sample(sorted(truth_strata[year]), 5000))
    if all_candidate_ids != expected_all:
        raise ValueError('Held-out stratified sample membership changed')
    if kev_candidate_ids != expected_kev:
        raise ValueError('Scored KEV membership changed')
    with (destination / 'candidate_recall.csv').open() as handle:
        for row in csv.DictReader(handle):
            expected = candidate_counts[(row['cohort'], row['publication_year'])]
            if int(row['eligible']) != expected['eligible'] or int(row['matched']) != expected['matched']:
                raise ValueError('Candidate recall counts disagree with audit')
            if abs(float(row['candidate_recall']) - expected['matched'] / expected['eligible']) > 1e-12:
                raise ValueError('Candidate recall ratio disagrees with audit')
    with (destination / 'heldout.csv').open() as handle:
        for row in csv.DictReader(handle):
            if int(row['matched']) + int(row['unknown']) + int(row['known_no_match']) != int(row['eligible']):
                raise ValueError('Coverage partition failed')
            if int(row['true_positive_products']) > int(row['predicted_products']):
                raise ValueError('Precision exceeds one')
            counts['heldout_cells'] += 1
    kit = destination / 'llm_kit'
    manifest = json.loads((kit / 'manifest.json').read_text())
    if manifest['frozen_settings_sha256'] != sha256_file(settings_path):
        raise ValueError('Kit used different frozen settings')
    for name, expected in manifest['files'].items():
        path = kit / name
        if sha256_file(path) != expected['sha256'] or path.stat().st_size != expected['bytes']:
            raise ValueError('Kit digest mismatch: ' + name)
    representatives = {}
    with (destination / 'dictionary_representatives.jsonl').open() as handle:
        for line in handle:
            triple, created, name = json.loads(line)
            representatives[tuple(triple)] = (created, name)
    identifiers = set()
    for record in read_jsonl(kit / 'inputs.jsonl.gz'):
        identifier = record['cve_id']
        if identifier in identifiers:
            raise ValueError('Duplicate kit CVE')
        identifiers.add(identifier)
        published, is_kev = metadata[identifier]
        if type(record['source_unknown']) is not bool:
            raise ValueError('Missing/invalid local source uncertainty flag')
        if not FIRST <= published <= CUTOFF:
            raise ValueError('Kit out of range')
        if re.search(r'(?i)\bCVE[\s_-]*\d{4}[\s_-]*\d{4,}\b', json.dumps(record['model_input'])):
            raise ValueError('Model-facing CVE identifier leaked')
        candidates = record['model_input']['candidates']
        if len(candidates) > 20:
            raise ValueError('Kit candidate limit exceeded')
        for candidate in candidates:
            triple = cpe_product(candidate['cpe_name'])
            created, actual_name = representatives[triple]
            if created > published or candidate['cpe_name'] != actual_name:
                raise ValueError('Kit CPE is not an available actual dictionary entry')
        counts['kit_records'] += 1
        counts['kit_kev'] += is_kev
        counts['kit_post_model_release'] += published >= POST_RELEASE
    expected_kit = set()
    other_strata = {}
    for identifier, (published, is_kev) in metadata.items():
        if not FIRST <= published <= CUTOFF:
            continue
        if is_kev or published >= POST_RELEASE:
            expected_kit.add(identifier)
        if not is_kev:
            other_strata.setdefault(date.fromordinal(published).year, []).append(identifier)
    generator = random.Random(manifest['sampling']['kit_other_seed'])
    for year in sorted(other_strata):
        expected_kit.update(generator.sample(sorted(other_strata[year]), 2500))
    if identifiers != expected_kit:
        raise ValueError('Kit union/stratified sample membership changed')
    for field, count in (('records', counts['kit_records']), ('kev', counts['kit_kev']),
                         ('post_model_release', counts['kit_post_model_release'])):
        if manifest['counts'][field] != count:
            raise ValueError('Kit manifest count mismatch: ' + field)
    baseline = {}
    with Path('results/stage2/kev_moments.csv').open() as handle:
        for row in csv.DictReader(handle):
            if row['method'] == 'cna-normalised' and row['moment'] == 'publication':
                baseline[row['publication_year']] = row
    with (destination / 'heldout.csv').open() as handle:
        for row in csv.DictReader(handle):
            if row['cohort'] != 'kev' or row['method'] != 'cna-normalised' or row['moment'] != 'publication':
                continue
            expected = baseline[row['publication_year']]
            for field in ('eligible', 'matched', 'predicted_products', 'true_positive_products', 'unknown'):
                if row[field] != expected[field]:
                    raise ValueError('Stage-2 baseline changed: ' + field)
            counts['stage2_baseline_cells_reproduced'] += 1
    independent = json.loads((destination / 'independent_check.json').read_text())
    if not independent['pass']:
        raise ValueError('Independent check failed')
    artifacts = {}
    for path in sorted(destination.rglob('*')):
        if path.is_file() and path.suffix not in ('.log',) and path.name not in ('artifacts.json', 'integrity_check.json'):
            artifacts[str(path.relative_to(destination))] = {'sha256': sha256_file(path), 'bytes': path.stat().st_size}
    write_json(destination / 'artifacts.json', artifacts)
    write_json(destination / 'integrity_check.json', {'pass': True, 'counts': counts,
        'release_manifest_sha256': PIN, 'frozen_settings_sha256': sha256_file(settings_path),
        'checks': ['source digests', 'pre-2023 development only', 'candidate creation dates', 'coverage partitions',
            'precision bounds', 'actual dictionary representatives', 'kit digests and required cohorts',
            'no CVE identifiers in model fields', 'stage-2 baseline equality', 'independent check']})
    print(json.dumps(dict(counts)))


if __name__ == '__main__':
    main()

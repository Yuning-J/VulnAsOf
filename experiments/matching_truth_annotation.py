"""Draw and hydrate the fixed 150-CVE annotation sheet from local snapshots."""
import json
import tarfile
from datetime import date
from pathlib import PurePosixPath

import numpy as np

from experiments.matching_inputs import load_dictionary, load_final_truth, read_records, verify_cache
from experiments.matching_truth import CUTOFF, DESTINATION, SOURCE_ROOT, STAGE2
from experiments.matching_truth_sources import verified_sources
from experiments.stage2_matching import make_methods
from vulnasof.matching.records import facts_on
from vulnasof.signals.files import write_csv, write_json


FIRST_2024 = date(2024, 1, 1).toordinal()
FIRST_2025 = date(2025, 1, 1).toordinal()
ANNOTATOR_FIELDS = ('annotator_affected_vendor_product', 'verdict_t_nvd', 'verdict_t_msrc',
                    'verdict_t_package', 'verdict_t_union', 'annotator_source_url', 'version_or_uncertainty_notes')


def cve_records(path, wanted):
    """Stream only requested CVE records from the pinned cvelistV5 tarball."""
    with tarfile.open(path, 'r|gz') as archive:
        for member in archive:
            parts = PurePosixPath(member.name).parts
            if len(parts) != 5 or parts[1] != 'cves' or not member.isfile() or not parts[-1].endswith('.json'):
                continue
            cve = parts[-1][:-5]
            if cve in wanted:
                record = json.load(archive.extractfile(member))
                assert record['cveMetadata']['cveId'] == cve
                yield cve, record['containers']


def affected_entries(containers):
    entries = []
    for source, providers in (('cna', (containers['cna'],)), ('adp', containers.get('adp', ()))):
        for provider in providers:
            for entry in provider.get('affected', ()):
                entries.append({'source': source, 'provider': provider['providerMetadata'], 'affected': entry})
    return entries


def annotation_days(record):
    days = {'cutoff': CUTOFF}
    if record.kev and record.kev <= CUTOFF:
        days['listing'] = record.kev
    return days


def disjoint_days(record, methods):
    nvd, _, normalised, _ = methods
    conflicts = []
    for moment, day in annotation_days(record).items():
        facts = facts_on(record, day)
        if not facts.configurations or not facts.affected:
            continue
        nvd_products = nvd.match(facts, day).products
        cna_products = normalised.match(facts, day).products
        if nvd_products and cna_products and nvd_products.isdisjoint(cna_products):
            conflicts.append(moment)
    return conflicts


def draw(generator, candidates, count):
    assert len(candidates) >= count
    if count == 0:
        return []
    return generator.choice(sorted(candidates), size=count, replace=False).tolist()


def sample_strata(path, possible_a, conflicts, mismatch):
    pools_a = {True: [], False: []}
    for cve, containers in cve_records(path, possible_a):
        if affected_entries(containers):
            pools_a[possible_a[cve]].append(cve)
    generator = np.random.default_rng(20261123)
    kev_count = min(25, len(pools_a[True]))
    non_kev_count = min(50 - kev_count, len(pools_a[False]))
    kev_count = 50 - non_kev_count
    a = draw(generator, pools_a[True], kev_count) + draw(generator, pools_a[False], non_kev_count)
    b = draw(generator, conflicts.keys() - set(a), 50)
    c = draw(generator, mismatch - set(a) - set(b), 50)
    assert len(set(a + b + c)) == 150
    audit = {'seed': 20261123, 'a_kev_available': len(pools_a[True]), 'a_non_kev_available': len(pools_a[False]),
             'a_kev_drawn': kev_count, 'a_non_kev_drawn': non_kev_count, 'b_pool': len(conflicts),
             'b_pool_after_excluding_a': len(conflicts.keys() - set(a)), 'c_pool': len(mismatch),
             'c_pool_after_excluding_a_b': len(mismatch - set(a) - set(b)),
             'draws': {'a': a, 'b': b, 'c': c}}
    return audit


def find_candidates(stage2, nvd, methods):
    possible_a, conflicts = {}, {}
    for record in read_records(stage2 / 'records.jsonl'):
        if record.published >= FIRST_2025 and not nvd[record.identifier]:
            possible_a[record.identifier] = bool(record.kev)
        if record.published >= FIRST_2024:
            moments = disjoint_days(record, methods)
            if moments:
                conflicts[record.identifier] = moments
    return possible_a, conflicts


def load_selected_records(stage2, selected):
    records = {}
    for record in read_records(stage2 / 'records.jsonl'):
        if record.identifier in selected:
            records[record.identifier] = record
    return records


def collect_record_text(containers):
    cna = containers['cna']
    descriptions = cna.get('descriptions', ())
    description = next((entry['value'] for entry in descriptions if entry['lang'].lower().startswith('en')), '')
    if not description and descriptions:
        description = descriptions[0]['value']
    urls = {}
    for container in (cna, *containers.get('adp', ())):
        for reference in container.get('references', ()):
            urls[reference['url']] = None
    return description, list(urls)


def matcher_outputs(record, methods):
    predictions = {}
    for moment, day in annotation_days(record).items():
        facts = facts_on(record, day)
        matches = {}
        for method in methods:
            prediction = method.match(facts, day)
            matches[method.name] = {'products': sorted(prediction.products), 'unknown': prediction.unknown}
        predictions[moment] = {'date': date.fromordinal(day).isoformat(), 'matchers': matches}
    return predictions


def save_sheet(destination, path, stage2, audit, conflicts, nvd, methods):
    selected = []
    for cves in audit['draws'].values():
        selected.extend(cves)
    records = load_selected_records(stage2, set(selected))
    raw = dict(cve_records(path, set(selected)))
    independent = {}
    with (destination / 'independent_truth.jsonl').open() as handle:
        for line in handle:
            cve, _, microsoft, packages = json.loads(line)
            if cve in records:
                independent[cve] = (microsoft, packages)
    assert len(records) == len(raw) == len(selected) == 150
    rows = []
    for stratum, cves in audit['draws'].items():
        for cve in cves:
            record = records[cve]
            description, urls = collect_record_text(raw[cve])
            microsoft, packages = independent.get(cve, ([], []))
            union = nvd[cve] | set(map(tuple, microsoft + packages))
            rows.append((stratum, cve, date.fromordinal(record.published).isoformat(), bool(record.kev), description,
                         json.dumps(affected_entries(raw[cve]), ensure_ascii=False), json.dumps(sorted(nvd[cve])),
                         json.dumps(microsoft), json.dumps(packages), json.dumps(sorted(union)),
                         json.dumps(matcher_outputs(record, methods)), json.dumps(conflicts.get(cve, [])),
                         json.dumps(urls), *([''] * len(ANNOTATOR_FIELDS))))
    headers = ('stratum', 'cve', 'publication_date', 'kev', 'description', 'cna_adp_affected_entries',
               'final_nvd_triples', 'msrc_triples', 'package_triples', 'union_triples', 'matcher_outputs',
               'disjoint_moments', 'reference_urls', *ANNOTATOR_FIELDS)
    write_csv(destination / 'annotation_sheet.csv', headers, rows)


def main():
    verify_cache(STAGE2, DESTINATION.parent / 'stage1b' / 'release')
    nvd = load_final_truth(STAGE2 / 'final_truth.jsonl')
    dictionary = load_dictionary(STAGE2 / 'dictionary.jsonl')
    methods = make_methods(dictionary, 0.85)
    directory = SOURCE_ROOT / 'cve_list_v5'
    provenance, = verified_sources(directory)
    path = directory / provenance['file']
    possible_a, conflicts = find_candidates(STAGE2, nvd, methods)
    mismatch = set()
    for row in json.loads((STAGE2 / 'mismatch_sample.json').read_text())['sample']:
        mismatch.add(row['cve'])
    audit = sample_strata(path, possible_a, conflicts, mismatch)
    save_sheet(DESTINATION, path, STAGE2, audit, conflicts, nvd, methods)
    audit['cve_record_source'] = provenance
    write_json(DESTINATION / 'annotation_sampling.json', audit)


if __name__ == '__main__':
    main()

"""Run fixed stage-2c truth construction, agreement and Stage-2 scoring offline."""
import argparse
import csv
import json
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path

from experiments.matching_inputs import load_final_truth, load_dictionary, read_records, verify_cache
from experiments.matching_truth_sources import (
    MAPPING_CUTOFF, learn_mapping, map_packages, read_debian, read_ghsa, read_msrc,
    union_truth, verified_sources,
)
from experiments.stage2_matching import COUNT_FIELDS, make_methods, write_counts
from vulnasof.matching.measures import count_prediction
from vulnasof.matching.records import facts_on
from vulnasof.signals.files import sha256_file, write_csv, write_json

SOURCE_ROOT = Path('inputs/raw')
DESTINATION = Path('results/matching_truth')
STAGE2 = Path('results/stage2')
CUTOFF = date(2026, 10, 26).toordinal()
VARIANTS = ('T-nvd', 'T-union', 'T-nvd-agree')
EMPTY = frozenset()


def catalogue_dates(path):
    published = {}
    with path.open() as handle:
        for line in handle:
            _, cve, day, *_ = json.loads(line)
            published[cve] = day
    return published


def build_truths(source_root, published, nvd, destination):
    provenance = {}
    for source in ('msrc_cvrf', 'ghsa', 'debian_tracker'):
        provenance[source] = verified_sources(source_root / source)
    write_json(destination / 'source_provenance.json', provenance)
    ghsa_path = source_root / 'ghsa' / provenance['ghsa'][0]['file']
    msrc = read_msrc((source_root / 'msrc_cvrf' / 'documents').glob('*.json'))
    packages = read_ghsa(ghsa_path)
    debian, not_affected = read_debian(source_root / 'debian_tracker' / 'debian-security-tracker.json')
    for cve, identities in debian.items():
        packages[cve].update(identities)
    mapping, training_cves = learn_mapping(packages, published, nvd)
    package_truth, unmapped = map_packages(packages, mapping)
    write_truth_audits(destination, msrc, package_truth, unmapped, not_affected, mapping, published, training_cves)
    return msrc, package_truth


def write_truth_audits(destination, msrc, packages, unmapped, not_affected, mapping, published, training):
    rows = []
    for identity, (triple, support, denominator) in sorted(mapping.items()):
        rows.append((*identity, *triple, support, denominator, support / denominator))
    write_csv(destination / 'package_mapping.csv', ('source', 'ecosystem', 'package', 'part', 'vendor',
              'product', 'support', 'cooccurring_cves', 'purity'), rows)
    for filename, links in (('unmapped_packages.csv', unmapped), ('debian_not_affected.csv', not_affected)):
        rows = []
        for cve, identities in sorted(links.items()):
            for identity in sorted(identities):
                rows.append((cve, *identity, cve in published))
        write_csv(destination / filename, ('cve', 'source', 'ecosystem', 'package', 'in_catalogue'), rows)
    missing_cpes = []
    with (destination / 'independent_truth.jsonl').open('w') as handle:
        for cve in sorted(msrc.keys() | packages.keys()):
            month, triples, missing = msrc.get(cve, ('', EMPTY, ()))
            for product_id, name in missing:
                missing_cpes.append((cve, month, product_id, name, cve in published))
            handle.write(json.dumps([cve, month, sorted(triples), sorted(packages.get(cve, EMPTY))]) + '\n')
    write_csv(destination / 'msrc_missing_cpe.csv', ('cve', 'document', 'product_id', 'name', 'in_catalogue'), missing_cpes)
    write_json(destination / 'mapping_check.json', {
        'exclusive_training_end': date.fromordinal(MAPPING_CUTOFF).isoformat(),
        'latest_training_publication': date.fromordinal(max(map(published.__getitem__, training))).isoformat(),
        'training_cves': sorted(training), 'mapped_packages': len(mapping),
        'unmapped_distinct_packages': len(set().union(*unmapped.values())),
        'unmapped_package_cve_links': sum(map(len, unmapped.values())),
        'debian_all_not_affected_links': sum(map(len, not_affected.values())),
        'msrc_missing_cpe_product_cve_links': len(missing_cpes),
    })


def count_agreement(counts, nvd, independent):
    if not independent:
        return
    counts['independent_covered'] += 1
    if not nvd:
        counts['no_nvd'] += 1
        return
    counts['both'] += 1
    counts['exact'] += nvd == independent
    counts['nvd_missing_products'] += bool(independent - nvd)
    counts['nvd_extra_products'] += bool(nvd - independent)


def count_unverifiable(counts, nvd, microsoft, packages):
    counts['catalogue'] += 1
    if nvd:
        return
    counts['no_nvd'] += 1
    counts['msrc'] += bool(microsoft)
    counts['package'] += bool(packages)
    counts['both_independent'] += bool(microsoft and packages)
    counts['any_independent'] += bool(microsoft or packages)


def score_moments(totals, record, year, methods, truths):
    for moment, day in (('publication', record.published), ('kev_listing', record.kev)):
        facts = facts_on(record, day)
        for method in methods:
            prediction = method.match(facts, day) if day <= CUTOFF else None
            for variant, truth in zip(VARIANTS, truths, strict=True):
                counts = totals[variant, str(year), moment, method.name]
                if not truth:
                    continue
                if prediction is None:
                    counts['outside_followup'] += 1
                    continue
                count_prediction(counts, prediction, truth)
                counts['before_publication'] += day < record.published


def write_table(path, dimensions, totals, measures):
    rows = []
    for key, counts in sorted(totals.items()):
        rows.append((*key, *map(counts.__getitem__, measures)))
    write_csv(path, (*dimensions, *measures), rows)


def measure(stage2, destination, nvd, msrc, packages):
    dictionary = load_dictionary(stage2 / 'dictionary.jsonl')
    threshold = json.loads((stage2 / 'threshold.json').read_text())['threshold']
    assert threshold == 0.85
    nvd_matcher, _, _, either = make_methods(dictionary, threshold)
    agreement, pool, moments = defaultdict(Counter), defaultdict(Counter), defaultdict(Counter)
    for year in range(2021, 2027):
        for label in ('KEV', 'non-KEV'):
            for source in ('T-msrc', 'T-package'):
                agreement[year, label, source]
    agreements = set()
    for record in read_records(stage2 / 'records.jsonl'):
        cve = record.identifier
        published = date.fromordinal(record.published)
        year = published.year
        nvd_truth = nvd[cve]
        _, microsoft, _ = msrc.get(cve, ('', EMPTY, ()))
        package_truth = packages.get(cve, EMPTY)
        independent = microsoft | package_truth
        if nvd_truth and independent == nvd_truth:
            agreements.add(cve)
        if 2021 <= year <= 2026:
            label = 'KEV' if record.kev else 'non-KEV'
            count_agreement(agreement[year, label, 'T-msrc'], nvd_truth, microsoft)
            count_agreement(agreement[year, label, 'T-package'], nvd_truth, package_truth)
        periods = [('all', 'all'), ('year', str(year))]
        if year == 2026:
            periods.append(('month', published.isoformat()[:7]))
            side = 'before 2026-04-15' if published.day < 15 else 'from 2026-04-15'
            if published.month == 4:
                periods.append(('April split', side))
        for key in periods:
            count_unverifiable(pool[key], nvd_truth, microsoft, package_truth)
        if record.kev and 2023 <= year <= 2026:
            union = union_truth(nvd_truth, microsoft, package_truth)
            restricted = nvd_truth if cve in agreements else EMPTY
            score_moments(moments, record, year, (nvd_matcher, either), (nvd_truth, union, restricted))
    assert pool['all', 'all']['no_nvd'] == 75918
    assert pool['year', '2026']['no_nvd'] == 48503
    assert pool['year', '2026']['catalogue'] == 87569
    write_table(destination / 'agreement.csv', ('publication_year', 'kev', 'source'), agreement,
                ('independent_covered', 'both', 'exact', 'nvd_missing_products', 'nvd_extra_products', 'no_nvd'))
    write_table(destination / 'unverifiable.csv', ('period_type', 'period'), pool,
                ('catalogue', 'no_nvd', 'msrc', 'package', 'both_independent', 'any_independent'))
    write_counts(destination / 'stage2_headlines.csv', ('truth', 'publication_year', 'moment', 'method'), moments)
    check_headlines(stage2, moments, destination)
    write_json(destination / 'exact_agreement_cves.json', sorted(agreements))


def check_headlines(stage2, totals, destination):
    checked = 0
    with (stage2 / 'kev_moments.csv').open(newline='') as handle:
        for row in csv.DictReader(handle):
            key = ('T-nvd', row['publication_year'], row['moment'], row['method'])
            if key not in totals:
                continue
            for field in COUNT_FIELDS:
                assert abs(totals[key][field] - float(row[field])) < 1e-10, (key, field)
            checked += 1
    assert checked == 16
    write_json(destination / 'stage2_check.json', {'headlines_agree': checked, 'count_fields_per_cell': len(COUNT_FIELDS)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root', type=Path, default=SOURCE_ROOT)
    args = parser.parse_args()
    DESTINATION.mkdir(parents=True, exist_ok=True)
    verify_cache(STAGE2, Path('results/stage1b/release'))
    write_json(DESTINATION / 'stage2_inputs.json', json.loads((STAGE2 / 'cache_checksums.json').read_text()))
    published = catalogue_dates(STAGE2 / 'records.jsonl')
    nvd = load_final_truth(STAGE2 / 'final_truth.jsonl')
    msrc, packages = build_truths(args.source_root, published, nvd, DESTINATION)
    print('Built and recorded independent product sets', flush=True)
    measure(STAGE2, DESTINATION, nvd, msrc, packages)
    print('Saved agreement, unverifiable pool and Stage-2 cells', flush=True)


if __name__ == '__main__':
    main()

"""Pinned archived inputs for the KEV product-truth audit."""
from collections import defaultdict
import json
from pathlib import Path
import tarfile

from experiments.decision_chain_inputs import (
    LAST, RELEASE_PIN, cohort_columns, inventory_index, project_truth, verify_file,
)
from experiments.decision_chain_matching import first_inventory_alerts, terminal_inventory_matches
from experiments.decision_chain_replay import eligible_snapshot_entries
from experiments.decision_chain_robustness_inference import arm_names
from experiments.decision_chain_robustness_measurements import read_indicators
from experiments.decision_chain_terminal_inputs import load_terminal_inputs
from experiments.kev_truth_audit_units import admission_witnesses, build_units
from experiments.matching_inputs import read_records
from experiments.matching_truth_annotation import cve_records
from experiments.matching_truth_sources import verified_sources
from vulnasof.signals.files import sha256_file
from vulnasof.signals.reader import SignalReader
from vulnasof.sources.products import cpe_product


def coverage_tiers(indicators, groups, cohort, inventory_truth):
    """Derive priority tiers and verify all addressable inventory/CVE pairs."""
    arms = arm_names('Two-tier', include_terminal=True)
    varying = set()
    addressable = set()
    pair_counts = {}
    for group, family in (('sampled', 'primary'), ('named', 'named')):
        count = 0
        for inventory in groups[group]:
            baseline = indicators.get((family, inventory, arms[0]), {})
            expected = set()
            for cve, column in cohort.items():
                if column in inventory_truth[inventory]:
                    expected.add(cve)
            if baseline.keys() != expected:
                raise ValueError(f'Archive addressable CVEs differ from final truth for {inventory}')
            for arm in arms[1:]:
                if indicators.get((family, inventory, arm), {}).keys() != baseline.keys():
                    raise ValueError(f'Archive Two-tier arm rosters differ for {inventory}')
            count += len(baseline)
            if group == 'sampled':
                addressable.update(baseline)
                for cve, (_, _, covered) in baseline.items():
                    if any(indicators[family, inventory, arm][cve][2] != covered for arm in arms[1:]):
                        varying.add(cve)
        pair_counts[group] = count
    if (len(varying), len(addressable - varying)) != (116, 51):
        raise ValueError('Archive does not yield the prescribed 116 and 51 priority CVEs')
    return varying, addressable, pair_counts


def project_admissions(records_path, records, cohort, bound, dictionary, reader, owners):
    """Reuse the replay matchers for direct inventory entries and triple witnesses."""
    singleton_owners = {}
    for triple in owners:
        singleton_owners[triple] = (triple,)
    projections = []
    for projection in (owners, singleton_owners):
        dated = first_inventory_alerts(records, cohort, dictionary, None, projection, LAST)['either']
        _, terminal_matches = terminal_inventory_matches(
            read_records(records_path), cohort, bound, dictionary, projection, LAST)
        inventory_names = set()
        for names in projection.values():
            inventory_names.update(names)
        terminal = {}
        for inventory in inventory_names:
            entries = eligible_snapshot_entries(reader, terminal_matches[inventory])
            entry_days = {}
            for column, day in entries.items():
                if day <= LAST:
                    entry_days[column] = day
            terminal[inventory] = entry_days
            dated.setdefault(inventory, {})
        projections.append((dated, terminal))
        records = read_records(records_path)
    (dated, terminal), (product_dated, product_terminal) = projections
    return (admission_witnesses(product_dated, owners, dated),
            admission_witnesses(product_terminal, owners, terminal))


def load_units(results):
    """Read and verify the fixed primary inputs and derive every eligible unit."""
    chain = results / 'decision_chain'
    stage2 = results / 'stage2'
    robustness = results / 'decision_chain_robustness'
    reader = SignalReader(results / 'epss' / 'release', RELEASE_PIN)
    if reader.manifest['schema_version'] != 7 or reader.manifest['last_day'] != LAST:
        raise ValueError('Expected the pinned schema-7 replay window')
    cohort = {}
    publications = reader.catalog['published']
    for cve, column in cohort_columns(reader).items():
        if publications[column] < reader.listings[column] <= LAST:
            cohort[cve] = column

    records, dictionary, bound, groups, provenance = load_terminal_inputs(reader, stage2, chain, cohort)
    if bound.keys() != cohort.keys():
        raise ValueError('The terminal CVE source lacks KEV cohort records')
    terminal_pins = json.loads((chain / 'terminal_matcher' / 'inputs.json').read_text())
    inventory_digest = verify_file(chain / 'inventories.json', terminal_pins['baseline_files']['inventories.json'])
    indicators_path = robustness / 'indicators.csv.gz'
    indicators = read_indicators(indicators_path)

    owners = inventory_index({**groups['sampled'], **groups['named']})
    triple_owners = {}
    for triple in owners:
        triple_owners[triple] = (triple,)
    truth_path = stage2 / 'final_truth.jsonl'
    by_inventory, _ = project_truth(truth_path, cohort, owners)
    varying, addressable, pair_counts = coverage_tiers(indicators, groups, cohort, by_inventory)
    by_triple, _ = project_truth(truth_path, cohort, triple_owners)
    triples_by_column = defaultdict(set)
    for triple, columns in by_triple.items():
        for column in columns:
            triples_by_column[column].add(triple)
    truth = {}
    for cve, column in cohort.items():
        truth[cve] = triples_by_column[column]

    either, terminal = project_admissions(stage2 / 'records.jsonl', records, cohort, bound, dictionary, reader, owners)
    units = build_units(cohort, truth, either, terminal, owners, groups['sampled'].keys(), varying, addressable)
    provenance.update({
        'saved_inventories_sha256': inventory_digest,
        'robustness_indicators_sha256': sha256_file(indicators_path),
        'catalog_sha256': reader.manifest['files']['catalog.npz'],
        'kev_labels_sha256': reader.manifest['files']['kev.npy'],
        'rejections_sha256': reader.manifest['files']['rejections.npy'],
    })
    return units, provenance, pair_counts


def dictionary_titles(path, wanted):
    """Return an English dictionary title when available, favouring nondeprecated entries."""
    choices = {}
    with tarfile.open(path, 'r|gz') as archive:
        for member in archive:
            if not member.isfile() or not member.name.endswith('.json'):
                continue
            with archive.extractfile(member) as handle:
                chunk = json.load(handle)
            for wrapper in chunk['products']:
                cpe = wrapper['cpe']
                triple = cpe_product(cpe['cpeName'])
                if triple not in wanted:
                    continue
                for entry in cpe.get('titles', ()):
                    title = entry['title'].strip()
                    if not title:
                        continue
                    preference = (not entry['lang'].lower().startswith('en'), cpe['deprecated'],
                                  cpe['created'], title)
                    choices[triple] = min(preference, choices.get(triple, preference))
    titles = {}
    for triple, preference in choices.items():
        titles[triple] = preference[-1]
    return titles


def load_sheet_context(stage2, source_root, units, provenance):
    """Hydrate the sheets with context from the verified bound CVE and CPE snapshots."""
    cve_directory = source_root / 'cve_list_v5'
    cve_source, = verified_sources(cve_directory)
    if cve_source['commit'] != provenance['cvelistV5_bound_commit']:
        raise ValueError('Annotation CVE snapshot does not match the terminal bound')
    cves = set()
    triples = set()
    for unit in units:
        cves.add(unit.cve)
        triples.add(unit.triple)
    records = dict(cve_records(cve_directory / cve_source['file'], cves))
    if records.keys() != cves:
        raise ValueError('The bound CVE archive lacks selected CVE records')
    cpe_provenance = json.loads((stage2 / 'dictionary_provenance.json').read_text())
    cpe_path = Path(cpe_provenance['source'])
    cpe_source, = cpe_provenance['provenance']
    verify_file(cpe_path, cpe_source['sha256'])
    titles = dictionary_titles(cpe_path, triples)
    return records, titles, {'cve_archive_sha256': cve_source['sha256'], 'cpe_archive_sha256': cpe_source['sha256']}

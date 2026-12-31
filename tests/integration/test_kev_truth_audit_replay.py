"""Exercise the primary replay and its independent check with local synthetic inputs."""
import csv
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import numpy as np

from experiments.decision_chain_inputs import (
    FIRST, SAMPLE_LAST, cohort_columns, inventory_index, project_truth, sample_inventories,
)
from experiments.decision_chain_matching import first_inventory_alerts
from experiments.decision_chain_replay import build_runs, fixed_arms, replay
from experiments.independent_kev_truth_audit_replay_check import verify_medians
from experiments.kev_truth_audit_replay import replay_audit
from experiments.kev_truth_audit_units import KEY_FIELDS
from experiments.matching_inputs import load_dictionary, read_records
from experiments.matching_truth_replay import save_variant
from support.cli import run_cli
from support.decision_chain_builders import LAST, release_fixture
from vulnasof.signals.files import sha256_file, write_csv, write_json, write_manifest
from vulnasof.signals.reader import SignalReader


WIDGET = ('a', 'vendor', 'widget')
OUTSIDE = ('a', 'outside', 'other')


def write_jsonl(path, rows):
    path.write_text(''.join(json.dumps(row) + '\n' for row in rows))


def audit_release(root):
    # Eight baseline-affected CVEs offer one ticket. The nontarget is the oracle's second choice.
    release = release_fixture(root, rejected=(0, 0, 0, 0)).directory
    identifiers = ['CVE-2023-0001']
    for index in range(1, 10):
        identifiers.append(f'CVE-2024-{index:04d}')
    published = np.array([SAMPLE_LAST] + [FIRST] * 9)
    np.savez(release / 'catalog.npz', identifiers=identifiers, published=published, lexical=np.arange(10),
             snapshot=np.full((10, 4), -1, dtype=np.int16))
    np.savez(release / 'cvss.npz', columns=[], days=[], scores=np.empty((0, 4), dtype=np.int16))
    dated = (0.0, 0.1, 0.8, 0.1, 0.1, 0.1, 0.1, 0.1, 0.2, 0.3)
    final = (0.0, 0.99, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.9, 0.6)
    np.save(release / 'epss.npy', np.array([dated, dated, dated, final], dtype=np.float32))
    np.save(release / 'lev.npy', np.zeros((4, 10), dtype=np.float32))
    np.save(release / 'ssvc.npy', np.empty((0, 3), dtype=np.int32))
    np.save(release / 'kev.npy', np.array([0] + [LAST] * 7 + [0, LAST], dtype=np.int32))
    np.save(release / 'rejections.npy', np.zeros(10, dtype=np.int32))

    matches = [{'vulnerable': True, 'product': WIDGET}]
    for index in range(49):
        matches.append({'vulnerable': True, 'product': ('a', 'vendor', f'extra-{index}')})
    roots = [{'children': [], 'matches': matches}]
    write_jsonl(release / 'configurations.jsonl', [(0, SAMPLE_LAST, roots)])
    write_jsonl(release / 'affected_products.jsonl', [])
    digest = write_manifest(release, FIRST, LAST, root / 'provenance.tsv', {'last_complete_day': LAST, 'feeds': []})
    sampled, sampling = sample_inventories(published, [(0, [(SAMPLE_LAST, roots)])])
    return SignalReader(release, digest), sampled, sampling


def audit_stage2(stage2, reader, named):
    stage2.mkdir()
    records, truth = [], []
    for column, cve in enumerate(reader.catalog['identifiers'].tolist()):
        published = int(reader.catalog['published'][column])
        alert = [WIDGET] if column == 9 else []
        records.append((column, cve, published, [(published, alert)], [(published, [])], 0, [], 0, 0))
        truth.append((cve, [WIDGET] if 1 <= column <= 8 else [OUTSIDE]))
    write_jsonl(stage2 / 'records.jsonl', records)
    write_jsonl(stage2 / 'final_truth.jsonl', truth)
    write_jsonl(stage2 / 'dictionary.jsonl', [(WIDGET, SAMPLE_LAST)])
    digests = {}
    for name in ('records.jsonl', 'dictionary.jsonl', 'final_truth.jsonl'):
        digests[name] = sha256_file(stage2 / name)
    write_json(stage2 / 'cache_checksums.json', {'release_manifest_sha256': reader.digest, 'files': digests})
    write_json(stage2 / 'input_provenance.json', {'manifest_sha256': reader.digest, 'verified_files': reader.manifest['files']})
    write_json(stage2 / 'truth_provenance.json', {'feeds': [], 'truth_file_sha256': digests['final_truth.jsonl']})
    named_products = {}
    for name, products in named.items():
        named_products[name] = {'products': products}
    write_json(stage2 / 'inventories.json', {'inventories': named_products})
    write_json(stage2 / 'artifacts.json', {'outputs': {'inventories.json': {'sha256': sha256_file(stage2 / 'inventories.json')}}})


def audit_baseline(previous, reader, sampled, sampling, named, stage2):
    previous.mkdir()
    write_json(previous / 'inventories.json', {'sampled': sampled, 'named': named, 'sampling': sampling})
    inventories = {**sampled, **named}
    cohort = cohort_columns(reader)
    owners = inventory_index(inventories)
    intersections, verifiable = project_truth(stage2 / 'final_truth.jsonl', cohort, owners)
    records = read_records(stage2 / 'records.jsonl')
    alerts = first_inventory_alerts(records, cohort, load_dictionary(stage2 / 'dictionary.jsonl'), None, owners, LAST)
    arms = tuple(arm for arm in fixed_arms() if arm.scenario == 'primary')
    runs = build_runs(inventories, intersections, verifiable, None, alerts, reader, FIRST, LAST, arms)
    replay(reader, runs, FIRST, LAST, 3, 9.0)
    save_variant(previous, reader, runs, last=LAST)


def read_csv(path):
    with path.open(newline='') as handle:
        return list(csv.DictReader(handle))


class AuditReplayTests(unittest.TestCase):
    def test_replay_removes_an_oracle_admission_and_adds_an_addressable_kev(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            reader, sampled, sampling = audit_release(root)
            stage2, previous, destination = root / 'stage2', root / 'decision_chain', root / 'replay'
            named = {'fixture_widget': [WIDGET], 'fixture_other': [OUTSIDE], 'fixture_empty': []}
            audit_stage2(stage2, reader, named)
            audit_baseline(previous, reader, sampled, sampling, named, stage2)
            key, adjudication = root / 'key.csv', root / 'adjudication.csv'
            removed, added = 'CVE-2024-0001', 'CVE-2024-0009'
            write_csv(key, KEY_FIELDS, [('rm', removed, *WIDGET, 1, 0, 0, 201, 1),
                                        ('add', added, *WIDGET, 0, 1, 0, 201, 3)])
            write_csv(adjudication, ('unit_id', 'affected'), [('rm', 'no'), ('add', 'yes')])

            replay_audit(adjudication, key, destination, [removed, added], release=reader.directory, stage2=stage2,
                         decision_chain=previous, release_pin=reader.digest, last=LAST)

            for name, addressable, preempted in (('baseline', 7, 1), ('removals_only', 6, 0), ('additions_only', 8, 1),
                                                ('audited', 7, 0)):
                with self.subTest(reference=name):
                    rows = read_csv(destination / name / 'outcomes.csv')
                    overall = []
                    for row in rows:
                        if row['inventory'] == 'sampled_000' and row['publication_year'] == 'all':
                            overall.append(row)
                    self.assertEqual(len(overall), 4)
                    self.assertTrue(all(row['tickets_offered'] == '1' for row in overall))
                    oracle = next(row for row in overall if row['arm'] == 'snapshot/Two-tier/snapshot')
                    self.assertEqual((int(oracle['addressable']), int(oracle['preempted'])), (addressable, preempted))
                    self.assertAlmostEqual(float(oracle['coverage']), preempted / addressable)

            summary = json.loads((destination / 'summary.json').read_text())
            variants = summary['variants']
            self.assertEqual(variants['baseline']['eligible_inventories'], 200)
            self.assertEqual(variants['baseline']['positive_total_effects'], 200)
            self.assertEqual(variants['removals_only']['zero_total_effects'], 200)
            self.assertAlmostEqual(variants['audited']['change_from_baseline_pp']['total'], -200 / 7)
            self.assertEqual(variants['audited_without_clusters'], variants['baseline'])
            self.assertEqual(summary['edit_counts_by_tier'], {'1': {'added': 0, 'removed': 1},
                                                             '2': {'added': 0, 'removed': 0},
                                                             '3': {'added': 1, 'removed': 0}})
            for name, path in (('release_manifest', reader.directory / 'manifest.json'), ('key', key),
                               ('final_truth', stage2 / 'final_truth.jsonl'), ('adjudication', adjudication),
                               ('inventories', previous / 'inventories.json')):
                self.assertEqual(summary['inputs_sha256'][name], sha256_file(path))
            self.assertEqual(summary['baseline_csv_rows_exact']['contrasts.csv'], 203 * 4 * 4)
            edits = read_csv(destination / 'edits.csv')
            self.assertEqual(list(edits[0]), ['unit_id', 'cve', 'part', 'vendor', 'product', 'tier', 'direction'])
            self.assertEqual(list(map(tuple, map(dict.values, edits))),
                             [('rm', removed, *WIDGET, '1', 'removed'), ('add', added, *WIDGET, '3', 'added')])
            report = (destination / 'REPORT.md').read_text()
            self.assertIn('| `baseline` | 200 | 200 | 0 | +14.3 (+0.0) |', report)
            self.assertEqual(verify_medians(destination).keys(), variants.keys())
            variants['audited']['median_effects_pp']['total'] = 0.0
            write_json(destination / 'summary.json', summary)
            with self.assertRaisesRegex(ValueError, 'audited total median differs'):
                verify_medians(destination)

    def test_independent_cli_reproduces_published_medians_from_synthetic_counts(self):
        with TemporaryDirectory() as temporary:
            destination = Path(temporary)
            baseline = destination / 'baseline'
            baseline.mkdir()
            effects = ('total', 'matching', 'ranking', 'interaction')
            rows = []
            for index, counts in enumerate(((572, 0, 272, 300), (524, 32, 400, 92), (434, 44, 200, 190))):
                for effect, count in zip(effects, counts, strict=True):
                    rows.append((f'sampled_{index:03d}', 'primary', 'all', effect, 1000, count, count / 1000, '', ''))
            write_csv(baseline / 'contrasts.csv', ('inventory', 'factorial', 'publication_year', 'effect', 'addressable',
                                                   'difference_cves', 'difference', 'lower_95', 'upper_95'), rows)
            medians = dict(zip(effects, (52.4, 3.2, 27.2, 19.0), strict=True))
            write_json(destination / 'summary.json', {'variants': {'baseline': {'median_effects_pp': medians}}})

            result = run_cli('experiments.independent_kev_truth_audit_replay_check', [destination])

            self.assertIn('reproduced the four published baseline medians', result.stdout)

    def test_independent_cli_reproduces_cvss_any_published_medians(self):
        with TemporaryDirectory() as temporary:
            destination = Path(temporary)
            baseline = destination / 'baseline'
            baseline.mkdir()
            effects = ('total', 'matching', 'ranking', 'interaction')
            rows = []
            for index, counts in enumerate(((120, 60, 10, -10), (110, 60, 0, 0), (100, 50, -10, 10))):
                for effect, count in zip(effects, counts, strict=True):
                    rows.append((f'sampled_{index:03d}', 'CVSS-any', 'all', effect, 1000, count, count / 1000, '', ''))
            write_csv(baseline / 'contrasts.csv', ('inventory', 'factorial', 'publication_year', 'effect', 'addressable',
                                                   'difference_cves', 'difference', 'lower_95', 'upper_95'), rows)
            medians = dict(zip(effects, (11.0, 6.0, 0.0, 0.0), strict=True))
            write_json(destination / 'summary.json',
                       {'factorial': 'CVSS-any', 'variants': {'baseline': {'median_effects_pp': medians}}})

            result = run_cli('experiments.independent_kev_truth_audit_replay_check', [destination])

            self.assertIn('(CVSS-any) and reproduced the four published baseline medians', result.stdout)

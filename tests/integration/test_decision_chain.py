"""Hand-built release fixtures for inventory admission, ranking and outcomes."""
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest

import numpy as np

from experiments.decision_chain_inputs import FIRST, SAMPLE_LAST, inventory_index, project_truth, sample_inventories
from experiments.decision_chain_matching import first_inventory_alerts, terminal_inventory_matches
from experiments.decision_chain_outcomes import bootstrap, collect_terminal_contrasts, ticket_counts
from experiments.decision_chain_replay import eligible_snapshot_entries, replay, ticket_allowances
from support.decision_chain_builders import LAST, fixture_run, release_fixture
from vulnasof.matching.dictionary import ProductDictionary
from vulnasof.matching.learned_alias import LearnedAliases
from vulnasof.matching.records import ProductRecord
from vulnasof.matching.recovery import RecoveryMatcher

WIDGET = ('a', 'vendor', 'widget')
OTHER = ('a', 'vendor', 'other')


def fixture_alerts(reader, configurations, affected):
    dictionary = ProductDictionary({WIDGET: FIRST})
    recovery = RecoveryMatcher(dictionary, LearnedAliases([]))
    identifier = str(reader.catalog['identifiers'][0])
    record = ProductRecord(0, identifier, int(reader.catalog['published'][0]), configurations, affected, 0, [], 0, 0)
    owners = {'fixture': [WIDGET]}
    return first_inventory_alerts([record], {identifier: 0}, dictionary, recovery, inventory_index(owners), LAST)


def collect_queue(queues, run, day, tickets, queue, selected):
    queues[day] = queue.tolist()


def terminal_fixture_run(reader):
    identifier = str(reader.catalog['identifiers'][0])
    record = ProductRecord(0, identifier, FIRST, [(FIRST, frozenset())], [(FIRST, ())],
                           int(reader.rejections[0]), [], 0, 0)
    bound_affected = {identifier: (('Vendor', 'Widget'),)}
    dictionary = ProductDictionary({WIDGET: LAST})
    owners = inventory_index({'fixture': [WIDGET]})
    _, matches = terminal_inventory_matches([record], {identifier: 0}, bound_affected, dictionary, owners, LAST)
    entries = eligible_snapshot_entries(reader, matches['fixture'])
    return fixture_run(reader, entries, (), matcher='terminal')


class DecisionChainTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_configuration_added_on_second_day_first_enters_on_second_day(self):
        reader = release_fixture(self.root)
        states = [(FIRST, frozenset()), (FIRST + 1, frozenset({WIDGET}))]

        alerts = fixture_alerts(reader, states, [(FIRST, ())])

        self.assertEqual(alerts['either']['fixture'], {0: FIRST + 1})

    def test_affected_name_added_on_second_day_first_enters_on_second_day(self):
        reader = release_fixture(self.root)
        affected = [(FIRST, ()), (FIRST + 1, (('Vendor', 'Widget'),))]

        alerts = fixture_alerts(reader, [(FIRST, frozenset())], affected)

        self.assertEqual(alerts['either']['fixture'], {0: FIRST + 1})

    def test_recovery_waits_for_owned_firmware_dictionary_entry(self):
        reader = release_fixture(self.root)
        hardware = ('h', 'vendor', 'widget')
        firmware = ('o', 'vendor', 'widget_firmware')
        dictionary = ProductDictionary({hardware: FIRST, firmware: FIRST + 2})
        recovery = RecoveryMatcher(dictionary, LearnedAliases([]))
        identifier = str(reader.catalog['identifiers'][0])
        states = [(FIRST, frozenset())]
        names = [(FIRST, (('Vendor', 'Vendor Widget Firmware 1.2'),))]
        record = ProductRecord(0, identifier, FIRST, states, names, 0, [], 0, 0)
        owners = inventory_index({'firmware_only': [firmware]})

        alerts = first_inventory_alerts([record], {identifier: 0}, dictionary, recovery, owners, LAST)

        self.assertEqual(alerts['either+recovery']['firmware_only'], {0: FIRST + 2})
        self.assertEqual(alerts['either']['firmware_only'], {})

    def test_alert_withdrawn_before_next_ticket_still_gets_selected(self):
        reader = release_fixture(self.root, publications=(0, 2, 2, 2))
        states = [(FIRST, frozenset()), (FIRST + 1, frozenset({WIDGET})), (FIRST + 2, frozenset())]
        alerts = fixture_alerts(reader, states, [(FIRST, ())])
        run = fixture_run(reader, alerts['either']['fixture'], (0, 1, 2, 3))

        replay(reader, [run], FIRST, LAST, age_days=3, severity=9.0)

        self.assertEqual(run.remediation.tolist(), [LAST, 0, 0, 0])

    def test_snapshot_all_products_reproduces_affected_publication_queue(self):
        reader = release_fixture(self.root, publications=(0, 1, 2, 2))
        truth_path = self.root / 'truth.jsonl'
        identifiers = reader.catalog['identifiers'].tolist()
        with truth_path.open('w') as handle:
            for identifier, products in zip(identifiers, ([WIDGET], [OTHER], [], []), strict=True):
                handle.write(json.dumps([identifier, products]) + '\n')
        columns = dict(zip(identifiers, range(4), strict=True))
        truth, verifiable = project_truth(truth_path, columns, inventory_index({'fixture': [WIDGET, OTHER]}))
        entries = eligible_snapshot_entries(reader, truth['fixture'])
        run = fixture_run(reader, entries, (0, 1), matcher='snapshot', verifiable=verifiable)
        queues = {}

        replay(reader, [run], FIRST, LAST, 3, 9.0, partial(collect_queue, queues))

        self.assertEqual(queues, {FIRST: [0], FIRST + 1: [0, 1], FIRST + 2: [0, 1], LAST: [0, 1]})

    def test_unverifiable_selection_has_its_own_ticket_category(self):
        reader = release_fixture(self.root, publications=(0, 0, 0, 0))
        run = fixture_run(reader, {3: FIRST}, (0, 1, 2), capacity=50, verifiable=(0, 1, 2))
        replay(reader, [run], FIRST, LAST, 3, 9.0)

        counts = ticket_counts(run, np.ones(len(run.columns), dtype=bool))

        self.assertEqual((counts['tickets_affected'], counts['tickets_false'], counts['tickets_unverifiable']), (0, 0, 1))

    def test_terminal_cna_only_match_enters_on_publication_day(self):
        reader = release_fixture(self.root)
        run = terminal_fixture_run(reader)
        queues = {}

        replay(reader, [run], FIRST, LAST, 3, 9.0, partial(collect_queue, queues))

        self.assertEqual(queues[FIRST], [0])

    def test_terminal_match_rejected_at_publication_never_enters(self):
        reader = release_fixture(self.root, rejected=(FIRST, 0, 0, 0))
        run = terminal_fixture_run(reader)
        queues = {}

        replay(reader, [run], FIRST, LAST, 3, 9.0, partial(collect_queue, queues))

        self.assertEqual(queues, dict.fromkeys(range(FIRST, LAST + 1), []))

    def test_terminal_match_returns_after_temporary_rejection(self):
        pauses = [('CVE-2024-0001', FIRST + 1, FIRST + 3)]
        reader = release_fixture(self.root, pauses=pauses)
        run = terminal_fixture_run(reader)
        queues = {}

        replay(reader, [run], FIRST, LAST, 3, 9.0, partial(collect_queue, queues))

        self.assertEqual(queues, {FIRST: [0], FIRST + 1: [], FIRST + 2: [], LAST: [0]})

    def test_terminal_contrasts_add_to_matching_under_both_score_clocks(self):
        rows = []
        for matcher, dated, snapshot in (('either', 2, 5), ('terminal', 4, 4), ('snapshot', 7, 8)):
            for clock, preempted in (('dated', dated), ('snapshot', snapshot)):
                rows.append({'inventory': 'sampled_000', 'arm': f'{matcher}/Two-tier/{clock}',
                             'addressable': 10, 'preempted': preempted})

        contrasts = collect_terminal_contrasts(rows, {})

        differences = {}
        for row in contrasts:
            differences[row['effect']] = row['difference_cves']
        self.assertEqual(differences, {'field_timing_r_dated': 2, 'oracle_gap_r_dated': 3, 'matching_r_dated': 5,
                                       'field_timing_r_snapshot': -1, 'oracle_gap_r_snapshot': 4,
                                       'matching_r_snapshot': 3, 'total_overstatement': 2})

    def test_cumulative_capacity_uses_prior_day_and_exact_floor(self):
        publications = FIRST + np.array([0] * 7 + [1] * 6 + [2] * 7)

        tickets = ticket_allowances(publications, FIRST, LAST, 15)

        self.assertEqual(tickets.tolist(), [0, 1, 0, 2])

    def test_week_resample_without_addressable_kev_leaves_interval_undefined(self):
        publications = FIRST + np.array([0, 7])
        addressable = np.array([True, False])
        preempted = np.array([1, 0])

        interval = bootstrap(preempted, addressable, publications)

        self.assertEqual(interval, (None, None))

    def test_unused_ticket_does_not_carry_to_first_alert(self):
        reader = release_fixture(self.root)
        run = fixture_run(reader, {0: FIRST + 2}, (0, 1, 2, 3))

        replay(reader, [run], FIRST, LAST, 3, 9.0)

        self.assertEqual(run.remediation.tolist(), [0, 0, 0, 0])

    def test_kev_prefix_starts_on_listing_day(self):
        reader = release_fixture(self.root, publications=(0, 0, 1, 1), listed=[FIRST + 2, 0, 0, 0])
        entries = eligible_snapshot_entries(reader, (0, 1, 2, 3))
        run = fixture_run(reader, entries, (0, 1, 2, 3), capacity=50)

        replay(reader, [run], FIRST, LAST, 3, 9.0)

        self.assertEqual(run.remediation.tolist(), [FIRST + 2, FIRST + 1, 0, 0])

    def test_snapshot_two_tier_uses_final_cvss_and_dated_uses_visible_cvss(self):
        reader = release_fixture(self.root, dated_cvss=(95, -1, -1, -1), final_cvss=(-1, 99, -1, -1))
        entries = eligible_snapshot_entries(reader, (0, 1, 2, 3))
        dated = fixture_run(reader, entries, (0, 1, 2, 3))
        snapshot = fixture_run(reader, entries, (0, 1, 2, 3), clock='snapshot')

        replay(reader, [dated, snapshot], FIRST, LAST, 3, 9.0)

        self.assertEqual((dated.remediation.tolist(), snapshot.remediation.tolist()),
                         ([FIRST + 1, 0, 0, 0], [0, FIRST + 1, 0, 0]))

    def test_snapshot_two_tier_uses_last_day_epss_and_dated_uses_current_day(self):
        reader = release_fixture(self.root)
        entries = eligible_snapshot_entries(reader, (0, 1, 2, 3))
        dated = fixture_run(reader, entries, (0, 1, 2, 3))
        snapshot = fixture_run(reader, entries, (0, 1, 2, 3), clock='snapshot')

        replay(reader, [dated, snapshot], FIRST, LAST, 3, 9.0)

        self.assertEqual((dated.remediation.tolist(), snapshot.remediation.tolist()),
                         ([0, FIRST + 1, 0, 0], [0, 0, 0, FIRST + 1]))

    def test_sampling_ignores_future_revisions_and_counts_unknown(self):
        matches = []
        for index in range(50):
            matches.append({'vulnerable': True, 'product': ('a', 'vendor', f'product-{index}')})
        year_end = [{'children': [], 'matches': matches}]
        future = [{'children': [], 'matches': [{'vulnerable': True, 'product': OTHER}]}]
        publications = np.array([SAMPLE_LAST, SAMPLE_LAST, SAMPLE_LAST + 1])
        points = [(0, [(SAMPLE_LAST, year_end), (SAMPLE_LAST + 1, future)]),
                  (1, [(SAMPLE_LAST, None), (SAMPLE_LAST + 1, future)]),
                  (2, [(SAMPLE_LAST + 1, future)])]

        inventories, diagnostics = sample_inventories(publications, points)

        self.assertEqual((len(inventories), diagnostics['universe_products'], diagnostics['unknown_configuration_cves']),
                         (200, 50, 1))
        self.assertTrue(all(len(set(inventory)) == 50 and OTHER not in inventory for inventory in inventories.values()))

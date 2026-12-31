import unittest

from experiments.kev_truth_audit_units import AuditUnit, admission_witnesses, build_units, select_units


class AuditUnitTests(unittest.TestCase):
    def test_units_use_owned_truth_or_admissions_and_assign_tiers(self):
        shared = ('a', 'vendor', 'shared')
        dated_only = ('a', 'vendor', 'dated')
        named_only = ('h', 'vendor', 'named')
        outside = ('o', 'vendor', 'outside')
        owners = {shared: ('s1', 's2', 'named'), dated_only: ('s1', 's2'), named_only: ('named',)}
        cohort = {'cve1': 1, 'cve2': 2, 'cve3': 3, 'cve4': 4}
        truth = {'cve1': {shared, outside}, 'cve2': {shared}, 'cve3': {outside}, 'cve4': {named_only}}
        either = {(1, dated_only): {'s2'}, (2, named_only): {'named'}, (3, shared): {'s1'}, (5, shared): {'s1'}}
        terminal = {(1, shared): {'s1'}, (1, dated_only): {'s1'}}

        units = build_units(cohort, truth, either, terminal, owners, {'s1', 's2'}, {'cve1'}, {'cve1', 'cve2'})

        self.assertEqual(units, [
            AuditUnit('cve1', dated_only, False, True, True, 2, 1),
            AuditUnit('cve1', shared, True, False, True, 3, 1),
            AuditUnit('cve2', shared, True, False, False, 3, 2),
            AuditUnit('cve2', named_only, False, True, False, 1, 3),
            AuditUnit('cve3', shared, False, True, False, 1, 3),
            AuditUnit('cve4', named_only, True, False, False, 1, 3),
        ])

    def test_admission_witnesses_include_ties_and_exclude_later_matches(self):
        first = ('a', 'vendor', 'first')
        tied = ('a', 'vendor', 'tied')
        late = ('a', 'vendor', 'late')
        owners = {first: ('s1',), tied: ('s1',), late: ('s1', 's2')}
        product_days = {first: {42: 10}, tied: {42: 10}, late: {42: 12}}
        inventory_days = {'s1': {42: 10}, 's2': {42: 12}}

        witnesses = admission_witnesses(product_days, owners, inventory_days)

        self.assertEqual(witnesses, {(42, first): {'s1'}, (42, tied): {'s1'}, (42, late): {'s2'}})

    def test_sampling_at_800_keeps_every_unit(self):
        units = make_sampling_units(800)

        selection = select_units(units)

        self.assertEqual(selection, units)

    def test_sampling_above_800_keeps_priority_and_draws_from_sorted_tier_three(self):
        units = make_sampling_units(805)

        selection = select_units(list(reversed(units)))

        self.assertEqual(len(selection), 800)
        self.assertEqual(len(set(selection)), 800)
        self.assertEqual(selection, select_units(units))
        self.assertEqual(selection[:797], units[:797])
        self.assertEqual(selection[797:], [units[797], units[798], units[803]])


def make_sampling_units(count):
    units = []
    for position in range(count):
        tier = 1 if position < 500 else 2 if position < 797 else 3
        units.append(AuditUnit(f'CVE-2026-{position:04}', ('a', 'vendor', 'product'), True, True, True, 1, tier))
    return units

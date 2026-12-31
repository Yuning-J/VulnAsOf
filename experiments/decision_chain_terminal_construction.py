"""Compare terminal matches, status-gated admission, and final NVD truth."""
from collections import Counter, defaultdict

from experiments.decision_chain_inputs import LAST
from experiments.decision_chain_replay import eligible_snapshot_entries


def classify_admission(reader, column, oracle_day, terminal_day, listing):
    """Identify the cause of a missing or late admission for an addressable CVE."""
    if terminal_day and terminal_day < listing:
        return ''
    if terminal_day:
        return 'temporary_rejection_through_listing'
    if oracle_day and oracle_day <= LAST:
        return 'terminal_fields_did_not_match_inventory'
    if reader.rejections[column]:
        return 'terminal_rejection_prevented_admission'
    return 'temporary_rejection_through_replay_close'


def compare_admissions(reader, groups, truth, verifiable, nvd_matches, either_matches):
    """Count inventory/CVE pairs and distinct CVEs for each construction measure."""
    entries = {}
    construction = []
    exceptions = []
    family_summaries = []
    for family, inventories in groups.items():
        family_pairs = Counter()
        family_cves = defaultdict(set)
        for inventory in inventories:
            oracle = eligible_snapshot_entries(reader, truth[inventory])
            nvd = eligible_snapshot_entries(reader, nvd_matches[inventory])
            terminal = eligible_snapshot_entries(reader, either_matches[inventory])
            entries[inventory] = terminal
            addressable = set()
            never_admitted = set()
            prelisting_misses = set()
            for column in truth[inventory]:
                published, listing = reader.catalog['published'][column], reader.listings[column]
                if not published < listing <= LAST:
                    continue
                addressable.add(column)
                terminal_day = terminal.get(column, 0)
                oracle_day = oracle.get(column, 0)
                nvd_day = nvd.get(column, 0)
                if not terminal_day or terminal_day > LAST:
                    never_admitted.add(column)
                reason = classify_admission(reader, column, oracle_day, terminal_day, listing)
                if reason:
                    prelisting_misses.add(column)
                if reason or nvd_day != oracle_day:
                    exceptions.append({'family': family, 'inventory': inventory,
                                       'cve': str(reader.catalog['identifiers'][column]),
                                       'publication_day': int(published), 'listing_day': int(listing),
                                       'oracle_entry_day': oracle_day or None, 'nvd_entry_day': nvd_day or None,
                                       'terminal_entry_day': terminal_day or None, 'terminal_miss_reason': reason})
            false_admissions = terminal.keys() - truth[inventory].keys()
            false_nvd = false_admissions & nvd.keys()
            measures = {
                'addressable': addressable,
                'nvd_missing_vs_oracle': oracle.keys() - nvd.keys(),
                'nvd_extra_vs_oracle': nvd.keys() - oracle.keys(),
                'nvd_missing_addressable_vs_oracle': addressable & (oracle.keys() - nvd.keys()),
                'terminal_kev_never_admitted': never_admitted,
                'terminal_kev_no_prelisting_admission': prelisting_misses,
                'false_admissions_verifiable': false_admissions & verifiable,
                'false_admissions_unverifiable': false_admissions - verifiable,
                'false_admissions_nvd': false_nvd,
                'false_admissions_cna_adp_only': false_admissions - false_nvd,
            }
            row = {'family': family, 'inventory': inventory}
            for measure, columns in measures.items():
                row[measure] = len(columns)
                family_pairs[measure] += len(columns)
                family_cves[measure].update(columns)
            construction.append(row)
        for measure, pairs in family_pairs.items():
            family_summaries.append({'family': family, 'measure': measure, 'inventory_cve_pairs': pairs,
                                     'distinct_cves': len(family_cves[measure])})
    return entries, construction, family_summaries, exceptions

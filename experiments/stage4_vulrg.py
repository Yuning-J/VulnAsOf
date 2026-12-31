"""Recover printed VulRG inputs and explicitly bounded EL diagnostics."""
from datetime import date
import json
import re
from pathlib import Path

import numpy as np

from experiments.stage4_common import ARCHIVE, DESTINATION, iso, pin_source, write_rows
from vulnasof.signals.files import write_json


def printed_rows(text, marker='D   Appendix: Vulnerabilities'):
    table = text[text.index(marker):]
    pattern = (r'(CVE-\d{4}-\d{4,})\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+'
               r'(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+([01])\s+(True|False)\s+([01])\s+(\d+)')
    rows = []
    for match in re.findall(pattern, table):
        identifier, base, exploitability, impact, epss, exploit, scope, ransomware, rank = match
        rows.append({'cve': identifier, 'cvss': float(base), 'exploitability': float(exploitability),
                     'impact': float(impact), 'epss': float(epss), 'exploit_exists': int(exploit),
                     'scope_changed': scope == 'True', 'ransomware': int(ransomware), 'paper_patch_rank': int(rank),
                     'binary_el': .3 * float(exploitability) / 10 + .4 * float(epss) + .3 * int(exploit)})
    if len(rows) != 55:
        raise ValueError('Expected all 55 Table 10 component-CVE rows')
    return rows


def date_fingerprint(reader, lookup, vectors, labels, printed):
    """Infer candidate score days, without treating them as known decisions."""
    columns = []
    expected = []
    identifiers = []
    for identifier, row in sorted(printed.items()):
        identifiers.append(identifier)
        columns.append(int(np.searchsorted(reader.catalog['identifiers'], identifier)))
        expected.append(row['epss'])
    all_days = np.arange(reader.manifest['first_day'], reader.manifest['last_day'] + 1)
    scores = lookup.epss(np.array(columns)[None, :], all_days[:, None])
    matches = np.abs(scores - np.array(expected)) < 5e-8
    counts = matches.sum(axis=1)
    positions = np.flatnonzero(counts == counts.max())
    candidates = []
    detail = []
    for position in positions:
        day = reader.manifest['first_day'] + int(position)
        candidates.append({'day': iso(day), 'matches': int(counts[position]), 'cves': len(columns)})
        for index, column in enumerate(columns):
            identifier = identifiers[index]
            score, source, version, exploitability, vector = vectors.get(column, day)
            epss = float(scores[position, index])
            evidence_day = int(labels['extended_evidence_all'][column])
            evidence_known = 0 < evidence_day <= day
            detail.append({'cve': identifier, 'candidate_day': iso(day), 'printed_epss': expected[index],
                'daily_epss': epss, 'epss_matches': bool(matches[position, index]),
                'printed_cvss': printed[identifier]['cvss'], 'dated_cvss': score,
                'dated_exploitability_unrounded': exploitability,
                'printed_exploit_exists': printed[identifier]['exploit_exists'], 'evidence_known': evidence_known,
                'printed_binary_el': printed[identifier]['binary_el'],
                'dated_public_evidence_proxy_el': .3 * exploitability / 10 + .4 * epss + .3 * evidence_known if exploitability >= 0 and epss >= 0 else None})
    write_rows('D_candidate_date_diagnostics', detail)
    write_json(DESTINATION / 'D_date_fingerprint.json', {'candidates': candidates,
        'rule': 'Maximum exact printed EPSS matches across every release day; diagnostic only, not a fitted ranking or known acquisition day.',
        'missing': 'No single date matches all 50 printed CVEs; observed exploitation is not exploit availability.'})


def run(reader, lookup, vectors, labels, provenance):
    directory = Path('inputs/vulrg_paper')
    for filename in ('VulRG_revised_paper.pdf', 'VulRG_supplemental_material_revised.pdf', 'VulRG - Supplemental Material.pdf', 'VulRG_ACM_revised.zip'):
        pin_source(directory / filename, provenance)
    archive_digests = json.loads((ARCHIVE / 'artifacts.json').read_text())
    for filename in ('vulrg-paper.txt', 'vulrg-supplement-original.txt'):
        if pin_source(ARCHIVE / filename, provenance) != archive_digests[filename]:
            raise ValueError(f'Archived VulRG text changed: {filename}')
    rows = printed_rows((ARCHIVE / 'vulrg-paper.txt').read_text())
    write_rows('D_printed_table10', rows)
    unique = {}
    for row in rows:
        if row['cve'] in unique:
            prior = unique[row['cve']]
            for field in ('cvss', 'exploitability', 'impact', 'epss', 'exploit_exists'):
                if prior[field] != row[field]:
                    raise ValueError('Repeated Table 10 CVE has conflicting inputs')
        unique[row['cve']] = row
    original_rows = printed_rows((ARCHIVE / 'vulrg-supplement-original.txt').read_text(), 'Table III presents')
    write_rows('D_original_supplement_table', original_rows)
    original_unique = {}
    for row in original_rows:
        original_unique[row['cve']] = row
    differences = []
    for identifier in sorted(set(unique) | set(original_unique)):
        for field in ('cvss', 'exploitability', 'impact', 'epss', 'exploit_exists', 'scope_changed', 'ransomware'):
            old = original_unique.get(identifier, {}).get(field)
            new = unique.get(identifier, {}).get(field)
            if old != new:
                differences.append({'cve': identifier, 'field': field, 'original': old, 'revised': new})
    write_json(DESTINATION / 'D_supplement_comparison.json', {'original_rows': len(original_rows),
        'original_unique_cves': len(original_unique), 'revised_unique_cves': len(unique), 'input_differences': differences,
        'comparison': 'Seven printed non-rank input fields; patch ranks may change across manuscript versions.'})
    date_fingerprint(reader, lookup, vectors, labels, unique)
    diagnostics = []
    for identifier, printed in sorted(unique.items()):
        column = int(np.searchsorted(reader.catalog['identifiers'], identifier))
        if column >= len(reader.listings) or reader.catalog['identifiers'][column] != identifier:
            raise ValueError('Printed VulRG CVE absent from release')
        for horizon in (0, 30):
            day = int(reader.catalog['published'][column]) + horizon
            entry = {'cve': identifier, 'horizon': horizon, 'day': iso(day), 'paper_binary_el': printed['binary_el'],
                     'cvss': None, 'exploitability': None, 'epss': None, 'evidence_known': None, 'proxy_el': None,
                     'reason': 'outside EPSS/release window'}
            if reader.manifest['first_day'] <= day <= reader.manifest['last_day']:
                score, source, version, exploitability, vector = vectors.get(column, day)
                epss = float(lookup.epss(np.array([column]), np.array([day]))[0])
                evidence_day = int(labels['extended_evidence_all'][column])
                evidence_known = 0 < evidence_day <= day
                entry.update(cvss=score if score >= 0 else None, exploitability=exploitability if exploitability >= 0 else None,
                             epss=epss if epss >= 0 else None, evidence_known=evidence_known,
                             proxy_el=.3 * exploitability / 10 + .4 * epss + .3 * evidence_known if epss >= 0 and exploitability >= 0 else None,
                             reason='public observed-exploitation proxy; not exploit availability or continuous ExploitScore')
            diagnostics.append(entry)
    write_rows('D_publication_diagnostics', diagnostics)
    write_json(DESTINATION / 'D_summary.json', {'printed_component_cve_rows': len(rows), 'unique_cves': len(unique),
        'published': {'sensitivity_mean_correlation': .82, 'np1_np2_correlation': .945,
                      'risk_rank_coherence': .996, 'ndcg5': {'openPLC': 1, 'ICS': .949, 'ES': .760, 'NP1': .987, 'NP2': .985}},
        'exact_reproduced': None, 'exact_asof': None,
        'missing': ['Decision/acquisition dates and historical source versions', 'Continuous ExploitScore components and eta weights',
                    'Executable original graph/risk/patch implementation and full parameter/scenario inputs',
                    'Dated exploit availability and threat-intelligence/zero-day estimates',
                    'Independent exploitation outcome labels and a temporal evaluation horizon'],
        'diagnostic_complete_publication': sum(row['horizon'] == 0 and row['proxy_el'] is not None for row in diagnostics),
        'diagnostic_complete_plus30': sum(row['horizon'] == 30 and row['proxy_el'] is not None for row in diagnostics)})

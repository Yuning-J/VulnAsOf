"""Independently recompute 2025 evidence coverage from raw local sources.

No primary evidence parsers, history reader, labels, or coverage modules are
imported. Git reads are limited to ancestors of the hard-coded trusted bound.
"""
from collections import Counter
import csv
from datetime import date, datetime, timezone
from html import unescape
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import subprocess

import numpy as np


def source_day(timestamp):
    moment = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).date().toordinal()


def independent_adp(clone, selected, cutoff):
    bound = 'a7a63eae47e4810785c55f3a3aaefe6bc0070f14'
    command = ['git', '--no-replace-objects', '-c', 'protocol.allow=never', '--git-dir=' + str(clone)]
    allowed = set(subprocess.check_output(command + ['rev-list', bound], text=True).splitlines())
    active, poc = {}, {}
    counts = Counter()
    with subprocess.Popen(command + ['log', bound, '--reverse', '--topo-order', '--root', '--no-renames',
                                     '--diff-merges=first-parent', '--raw', '--no-abbrev', '--format=@%H %ct'],
                          stdout=subprocess.PIPE, text=True) as commits:
        with subprocess.Popen(command + ['cat-file', '--batch'], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as blobs:
            for line in commits.stdout:
                if line.startswith('@'):
                    commit, seconds = line[1:].split()
                    if commit not in allowed:
                        raise ValueError('Independent walk crossed bound')
                    day = datetime.fromtimestamp(int(seconds), timezone.utc).date().toordinal()
                    counts['bounded_commits'] += 1
                    continue
                if not line.startswith(':') or day > cutoff:
                    continue
                metadata, path = line.rstrip('\n').split('\t', 1)
                cve = path.rsplit('/', 1)[-1].removesuffix('.json')
                if cve not in selected:
                    continue
                fields = metadata.split()
                if fields[4] == 'D':
                    continue
                blob = fields[3]
                blobs.stdin.write((blob + '\n').encode())
                blobs.stdin.flush()
                header = blobs.stdout.readline().split()
                if len(header) != 3 or header[0].decode() != blob or header[1] != b'blob':
                    raise ValueError('Independent blob framing error')
                record = json.loads(blobs.stdout.read(int(header[2])))
                if blobs.stdout.read(1) != b'\n' or record['cveMetadata']['cveId'] != cve:
                    raise ValueError('Independent blob identifier error')
                counts['selected_record_versions'] += 1
                for container in record.get('containers', {}).get('adp', []):
                    if container.get('providerMetadata', {}).get('orgId') != '134c704f-9b21-4f2e-91b3-4a467353bcc0':
                        continue
                    for metric in container.get('metrics', []):
                        other = metric.get('other', {})
                        content = other.get('content', {})
                        if other.get('type', '').lower() != 'ssvc' or content.get('role') != 'CISA Coordinator':
                            continue
                        for option in content.get('options', []):
                            value = option.get('Exploitation', '').lower()
                            if value == 'active':
                                active[cve] = min(day, active.get(cve, day))
                            if value in ('poc', 'active'):
                                poc[cve] = min(day, poc.get(cve, day))
            blobs.stdin.close()
            if blobs.wait():
                raise ValueError('Independent cat-file failed')
        if commits.wait():
            raise ValueError('Independent git walk failed')
    return active, poc, dict(counts)


def independent_msrc(directory):
    dates = {}
    for path in sorted((directory / 'documents').glob('*.json')):
        document = json.loads(path.read_text())
        for vulnerability in document['Vulnerability']:
            exploited = False
            for threat in vulnerability.get('Threats', []):
                if threat['Type'] == 1:
                    for setting in threat['Description']['Value'].lower().split(';'):
                        if setting.strip().replace(' ', '') == 'exploited:yes':
                            exploited = True
            if not exploited:
                continue
            initial, explicit, ambiguous = [], [], False
            for revision in vulnerability['RevisionHistory']:
                day = source_day(revision['Date'])
                initial.append(day)
                text = ' '.join(unescape(re.sub(r'<.*?>', ' ', revision['Description']['Value'])).split()).lower()
                if re.search(r'\bexploited\b.{0,100}?\bto\s+yes\b', text):
                    explicit.append(day)
                if re.search(r'\b(exploited|exploit status|active attack)\b', text):
                    ambiguous = True
            if explicit:
                day = min(explicit)
            elif ambiguous:
                continue
            else:
                if vulnerability.get('ReleaseDateSpecified'):
                    initial.append(source_day(vulnerability['ReleaseDate']))
                day = min(initial)
            cve = vulnerability['CVE']
            dates[cve] = min(day, dates.get(cve, day))
    return dates


def main():
    destination = Path('results/evidence')
    release = destination / 'release'
    manifest = json.loads((release / 'manifest.json').read_text())
    with np.load(release / 'catalog.npz', allow_pickle=False) as catalog:
        identifiers, publications = catalog['identifiers'], catalog['published']
    rejections = np.load(release / 'rejections.npy', allow_pickle=False)
    kev = np.load(release / 'kev.npy', allow_pickle=False)
    selected = set()
    columns = []
    for column, cve in enumerate(identifiers):
        if date.fromordinal(int(publications[column])).year == 2025:
            selected.add(str(cve))
            columns.append(column)
    root = Path('inputs/raw')
    active, poc, history_counts = independent_adp(root / 'cve_list_v5/cvelistV5-history.git', selected, manifest['last_day'])
    dates = {'inthewild': {}, 'project_zero': {}, 'adp_active': active,
             'msrc': independent_msrc(root / 'msrc_cvrf'), 'adp_poc_or_active': poc}
    with sqlite3.connect('file:' + str(root / 'labels/inthewild/inthewild.db') + '?mode=ro&immutable=1', uri=True) as connection:
        for cve, timestamp, source in connection.execute("SELECT id,timeStamp,source FROM exploits WHERE type='exploitation'"):
            if cve not in selected or source == 'CISA':
                continue
            day = source_day(timestamp)
            if day <= date(2024, 12, 30).toordinal():
                dates['inthewild'][cve] = min(day, dates['inthewild'].get(cve, day))
    with (root / 'labels/project_zero_itw.csv').open() as handle:
        for row in csv.DictReader(handle):
            timestamp = row['Date Patched']
            if timestamp in ('', '???', 'N/A', 'Unknown'):
                continue
            day = source_day(timestamp)
            if day > date(2024, 12, 30).toordinal():
                continue
            for cve in re.findall(r'CVE-\d{4}-\d{4,}', row['CVE']):
                dates['project_zero'][cve] = min(day, dates['project_zero'].get(cve, day))
    rows = []
    for source in (*dates, 'extended_non_kev'):
        evidence_days = []
        kev_count = non_kev_count = total_kev = 0
        for column in columns:
            cve = str(identifiers[column])
            total_kev += kev[column] > 0
            candidates = []
            sources = ('inthewild', 'project_zero', 'adp_active', 'msrc') if source == 'extended_non_kev' else (source,)
            for name in sources:
                day = dates[name].get(cve)
                if day and day <= manifest['last_day'] and not rejections[column]:
                    candidates.append(day)
            if not candidates:
                continue
            day = min(candidates)
            if kev[column]:
                kev_count += 1
                evidence_days.append(int(kev[column]) - day)
            else:
                non_kev_count += 1
        quartiles = np.percentile(evidence_days, [25, 50, 75]).tolist() if evidence_days else [None] * 3
        rows.append({'publication_year': 2025, 'source': source, 'catalogue': len(columns),
                     'kev': int(total_kev), 'kev_with_evidence': kev_count,
                     'share': kev_count / total_kev if total_kev else None,
                     'lead_p25': quartiles[0], 'lead_median': quartiles[1], 'lead_p75': quartiles[2],
                     'non_kev_with_evidence': non_kev_count})
    primary = json.loads((destination / 'coverage.json').read_text())
    comparisons = 0
    for row in rows:
        expected = next(candidate for candidate in primary if candidate['publication_year'] == 2025 and candidate['source'] == row['source'])
        if row != expected:
            raise ValueError('Independent coverage differs: ' + repr((row, expected)))
        comparisons += len(row)
    audit = {'passed': True, 'year': 2025, 'coverage': rows, 'compared_cells': comparisons,
             'release_manifest_sha256': hashlib.sha256((release / 'manifest.json').read_bytes()).hexdigest(),
             'history': history_counts, 'imports_primary_modules': False}
    (destination / 'independent_2025_check.json').write_text(json.dumps(audit, indent=2) + '\n')
    print(json.dumps(audit, indent=2))


if __name__ == '__main__':
    main()

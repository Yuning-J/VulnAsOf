"""Publication-day CNA fields and archived retrieval outcomes by assigning CNA."""
from bisect import bisect_right
from collections import Counter, defaultdict
import csv
from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess

import numpy as np

from experiments.decision_chain_inputs import LAST, verify_file
from experiments.epss_listing_event_study import iso, write_rows
from experiments.extraction.run_extraction import iter_jsonl
from experiments.matching_inputs import PIN, load_dictionary
from experiments.stage3_paper_decomposition import CATEGORIES, paper_category
from experiments.stage3_paired_evaluation import MODEL_RUN, RELEASE, STAGE2
from experiments.stage3_retrieval import DESTINATION as RETRIEVAL
from vulnasof.matching.identifier_candidates import package_urls, purl_pair
from vulnasof.signals.files import sha256_file
from vulnasof.sources.affected_products import has_affected
from vulnasof.sources.cve_record_history import BOUND, RECORD_PATH
from vulnasof.sources.products import cpe_product

OTHER = 'Other CNAs'


class UnavailableCNA(Exception):
    """Required offline CVE List metadata are unavailable."""


def top_ten(names):
    counts = Counter(names)
    return sorted(sorted(counts), key=counts.__getitem__, reverse=True)[:10]


def publication_cohort(pins):
    """Reproduce the combined Stage 1b endpoint and retain the CNA contribution."""
    manifest_path = RELEASE / 'manifest.json'
    pins[str(manifest_path)] = verify_file(manifest_path, PIN)
    manifest = json.loads(manifest_path.read_text())
    if manifest['last_day'] != LAST:
        raise ValueError('Unexpected stage 1b end date')
    for name in ('catalog.npz', 'labels.npz', 'affected_products.jsonl', 'affected_history_sources.json',
                 'rejections.npy'):
        pins[str(RELEASE / name)] = verify_file(RELEASE / name, manifest['files'][name])
    with np.load(RELEASE / 'catalog.npz', allow_pickle=False) as archive:
        published = archive['published']
        identifiers = archive['identifiers']
    with np.load(RELEASE / 'labels.npz', allow_pickle=False) as archive:
        kev = archive['kev']
    rejected = np.load(RELEASE / 'rejections.npy', allow_pickle=False)
    pauses = defaultdict(list)
    for cve, start, end in manifest['snapshot'].get('rejection_pauses', ()):
        pauses[cve].append((start, end))
    included = ((published >= date(2024, 1, 1).toordinal()) & (published < date(2026, 1, 1).toordinal())
                & (kev > 0) & (kev <= LAST))
    states = {}
    with (RELEASE / 'affected_products.jsonl').open() as handle:
        for line in handle:
            col = int(line[1:line.index(',')])
            if included[col]:
                _, day, products = json.loads(line)
                if day <= published[col]:
                    states[col] = products
    counts = defaultdict(Counter)
    cohort = {}
    for col in np.flatnonzero(included):
        cve, day = str(identifiers[col]), int(published[col])
        visible = (not rejected[col] or day < rejected[col]) and not any(a <= day < b for a, b in pauses[cve])
        entries = states.get(col) if visible else []
        cna = []
        for entry in entries or ():
            if entry['source'] == 'cna':
                cna.append(entry)
        cohort[cve] = {'day': day, 'visible': bool(visible), 'named': has_affected(cna),
                       'combined': has_affected(entries)}
        group = counts[str(date.fromordinal(day).year)]
        group['eligible'] += 1
        group['affected'] += has_affected(entries)
        group['affected_unknown'] += entries is None
    path = RELEASE.parent / 'kev_coverage.csv'
    pins[str(path)] = sha256_file(path)
    expected = {}
    with path.open(newline='') as handle:
        for row in csv.DictReader(handle):
            year = row['publication_year']
            if year in ('2024', '2025') and row['moment'] == 'publication':
                expected[year] = {}
                for field in ('eligible', 'affected', 'affected_unknown'):
                    expected[year][field] = int(row[field])
    if dict(counts) != expected:
        raise ValueError(f'Stage 1b publication totals differ: {dict(counts)} vs {expected}')
    return cohort, expected


def retrieval_cohort(pins):
    settings = RETRIEVAL / 'frozen_settings.json'
    check = RETRIEVAL / 'paper_decomposition_check.json'
    paper = RETRIEVAL / 'paper_decomposition.csv'
    for path in (settings, check, paper):
        pins[str(path)] = sha256_file(path)
    audit = MODEL_RUN / 'per_cve_audit.jsonl.gz'
    dictionary_path = STAGE2 / 'dictionary.jsonl'
    pins[str(audit)] = verify_file(audit, json.loads(check.read_text())['audit_sha256'])
    digest = json.loads(settings.read_text())['input_sha256'][str(dictionary_path)]
    pins[str(dictionary_path)] = verify_file(dictionary_path, digest)
    dictionary = load_dictionary(dictionary_path)
    cohort = {}
    counts = defaultdict(Counter)
    for row in iter_jsonl(audit):
        if not row['kev'] or not row['truth']:
            continue
        if row['day'] > LAST or row['cve'] in cohort:
            raise ValueError('Duplicate or out-of-window audit record')
        category = paper_category(row, set(map(tuple, row['truth'])), dictionary)
        cohort[row['cve']] = category
        year = str(date.fromordinal(row['day']).year)
        counts[year]['eligible'] += 1
        counts[year][category] += 1
    expected = {}
    with paper.open(newline='') as handle:
        for row in csv.DictReader(handle):
            if row['cohort'] == 'kev':
                group = Counter()
                for key in ('eligible', *CATEGORIES):
                    group[key] = int(row[key])
                expected[row['year']] = group
    if (counts != expected or len(cohort) != 720
            or sum(group[CATEGORIES[1]] for group in counts.values()) != 84):
        raise ValueError(f'Paper decomposition differs: {dict(counts)} vs {expected}')
    return cohort, expected


def git_command(clone):
    return ['git', '--no-replace-objects', '-c', 'protocol.allow=never', '--git-dir=' + str(clone)]


def record_versions(cohort, wanted, pins):
    """Read the last tree by UTC close and the last tree on each publication day."""
    source = json.loads((RELEASE / 'affected_history_sources.json').read_text())
    clone = Path(source['clone_path'])
    if not clone.is_dir():
        raise UnavailableCNA(f'Missing local CVE List history at {clone}')
    if source['bound_commit'] != BOUND:
        raise ValueError('Stage 1b CVE List history bound differs')
    git = git_command(clone)
    history = subprocess.check_output([*git, 'rev-list', '--timestamp', '--first-parent',
                                       f'--before={iso(LAST)}T23:59:59Z', BOUND], text=True)
    commits = {}
    for line in history.splitlines():
        stamp, commit = line.split()
        day = datetime.fromtimestamp(int(stamp), timezone.utc).date().toordinal()
        if day > LAST:
            raise ValueError('History exceeded the replay close')
        commits.setdefault(day, commit)
    days = sorted(commits)
    close = commits[days[-1]]
    tree = subprocess.check_output([*git, 'ls-tree', '-r', '--name-only', close, 'cves'], text=True)
    paths = {}
    for path in tree.splitlines():
        match = RECORD_PATH.fullmatch(path)
        if match and match['cve'] in wanted:
            paths[match['cve']] = path
    if wanted - paths.keys():
        raise UnavailableCNA(f'Missing CVE List records in {clone} at {close}: {sorted(wanted - paths.keys())}')
    requests = []
    for cve in sorted(wanted):
        requests.append((cve, 'close', close))
        if cve in cohort and cohort[cve]['visible']:
            index = bisect_right(days, cohort[cve]['day']) - 1
            if index >= 0:
                requests.append((cve, 'publication', commits[days[index]]))
    records = {}
    with subprocess.Popen([*git, 'cat-file', '--batch'], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        for cve, moment, commit in requests:
            spec = f'{commit}:{paths[cve]}'
            process.stdin.write((spec + '\n').encode())
            process.stdin.flush()
            header = process.stdout.readline().decode().strip()
            if header == spec + ' missing' and moment == 'publication':
                continue
            fields = header.split()
            if len(fields) != 3 or fields[1] != 'blob':
                raise UnavailableCNA(f'Cannot read {spec} in {clone}')
            raw = process.stdout.read(int(fields[2]))
            if process.stdout.read(1) != b'\n':
                raise ValueError('Incomplete local Git record')
            pins[f'{clone}@{spec}'] = hashlib.sha256(raw).hexdigest()
            record = json.loads(raw)
            if record['cveMetadata']['cveId'] != cve:
                raise ValueError(f'CVE metadata mismatch at {spec}')
            records[cve, moment] = record
        process.stdin.close()
        if process.wait():
            raise UnavailableCNA(f'Cannot read local CVE List blobs in {clone}')
    return records, str(clone), close


def cna_identifiers(container):
    """Inspect structured CPEs and explicit package URLs only inside the CNA container."""
    criteria = []
    urls = []
    for entry in container.get('affected', ()):
        criteria.extend(entry.get('cpes', ()))
        urls.extend(package_urls(entry))
        for key in ('packageName', 'collectionURL'):
            value = entry.get(key)
            if isinstance(value, str) and value.startswith('pkg:'):
                urls.append(value)
    pending = list(container.get('cpeApplicability', ()))
    while pending:
        node = pending.pop()
        pending.extend(node.get('nodes', ()))
        pending.extend(node.get('children', ()))
        for match in node.get('cpeMatch', ()):
            criteria.append(match.get('criteria'))
    cpe = False
    for value in criteria:
        if not isinstance(value, str):
            continue
        if value.startswith('cpe:/') and len(value[5:].split(':')) >= 3:
            cpe = True
        elif value.startswith('cpe:2.3:'):
            try:
                cpe_product(value)
                cpe = True
            except ValueError:
                continue
    return cpe, any(purl_pair(url, '') for url in urls)


def grouped_counts(names, publication, retrieval):
    leaders = top_ten(names[cve] for cve in publication)
    rows = []
    for group in (*leaders, OTHER, 'Total'):
        counts = Counter()
        for cve, name in names.items():
            if group != 'Total' and group != (name if name in leaders else OTHER):
                continue
            if cve in publication:
                counts['kev'] += 1
                for key in ('named', 'cpe', 'purl', 'combined'):
                    counts[key] += int(publication[cve][key])
            if cve in retrieval:
                counts['eligible'] += 1
                counts[retrieval[cve]] += 1
        row = {'cna': group, 'kev': counts['kev']}
        for field in ('named', 'cpe', 'purl', 'combined'):
            row[field] = counts[field]
            row[field + '_share'] = counts[field] / counts['kev'] if counts['kev'] else None
        for field in ('eligible', *CATEGORIES):
            row[field] = counts[field]
        rows.append(row)
    for field, total in rows[-1].items():
        if field != 'cna' and not field.endswith('_share') and sum(row[field] for row in rows[:-1]) != total:
            raise ValueError(f'CNA groups fail to sum for {field}')
    return rows


def breakdown(output, pins):
    publication, availability = publication_cohort(pins)
    retrieval, decomposition = retrieval_cohort(pins)
    wanted = set(publication) | set(retrieval)
    try:
        records, source, close = record_versions(publication, wanted, pins)
        names = {}
        for cve in sorted(wanted):
            name = records[cve, 'close']['cveMetadata'].get('assignerShortName')
            if not name:
                raise UnavailableCNA(f'Missing cveMetadata.assignerShortName for {cve} in {source} at {close}')
            names[cve] = name
            if cve in publication:
                container = records.get((cve, 'publication'), {}).get('containers', {}).get('cna', {})
                publication[cve]['cpe'], publication[cve]['purl'] = cna_identifiers(container)
    except (UnavailableCNA, subprocess.CalledProcessError) as error:
        return {'unavailable': str(error)}
    rows = grouped_counts(names, publication, retrieval)
    total = rows[-1]
    for key in ('eligible', *CATEGORIES):
        if total[key] != sum(group[key] for group in decomposition.values()):
            raise ValueError(f'Grouped retrieval total differs for {key}')
    if (total['kev'] != sum(group['eligible'] for group in availability.values())
            or total['combined'] != sum(group['affected'] for group in availability.values())):
        raise ValueError('Grouped publication totals differ')
    write_rows(output / 'cna.csv', rows)
    return {'source': source, 'commit': close, 'rows': rows, 'availability': availability,
            'decomposition': decomposition}

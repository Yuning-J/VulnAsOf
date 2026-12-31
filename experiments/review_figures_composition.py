"""Describe the frozen recovery kit before and after the final NVD truth filter."""
from collections import Counter, defaultdict
from datetime import date
import gzip
import json
import tarfile

from experiments.matching_inputs import read_records
from experiments.stage3_inputs import CUTOFF, POST_RELEASE
from vulnasof.matching.records import facts_on
from vulnasof.sources.cve_record_history import RECORD_PATH

PRIOR_START = date(2025, 8, 15).toordinal()
PRIOR_CUTOFF = date(2025, 10, 26).toordinal()


def kit_identifiers(path):
    identifiers = set()
    with gzip.open(path, 'rt') as handle:
        for line in handle:
            identifier = json.loads(line)['cve_id']
            if identifier in identifiers:
                raise ValueError(f'Duplicate kit CVE {identifier}')
            identifiers.add(identifier)
    return identifiers


def window_records(path, kit):
    post_release = []
    prior_window = []
    seen = set()
    for record in read_records(path):
        in_kit = record.identifier in kit
        if in_kit:
            if record.identifier in seen:
                raise ValueError(f'Duplicate release CVE {record.identifier}')
            seen.add(record.identifier)
        if in_kit and POST_RELEASE <= record.published <= CUTOFF:
            post_release.append(record)
        if PRIOR_START <= record.published <= PRIOR_CUTOFF:
            prior_window.append(record)
    if seen != kit:
        raise ValueError('Recovery kit contains CVEs outside the release catalogue')
    return post_release, prior_window


def read_assigners(archive_path, wanted):
    """Read the assigning organization from CVE metadata in the pinned archive."""
    assigners = {}
    with tarfile.open(archive_path, 'r|gz') as archive:
        for member in archive:
            if not member.isfile():
                continue
            match = RECORD_PATH.fullmatch(member.name.partition('/')[2])
            if match is None or match['cve'] not in wanted:
                continue
            identifier = match['cve']
            with archive.extractfile(member) as handle:
                record = json.load(handle)
            metadata = record['cveMetadata']
            if identifier in assigners or metadata['cveId'] != identifier:
                raise ValueError(f'Unexpected CVE Program record for {identifier}')
            org_id = metadata.get('assignerOrgId')
            name = metadata.get('assignerShortName')
            if not name:
                provider = record.get('containers', {}).get('cna', {}).get('providerMetadata', {})
                if provider.get('orgId') == org_id:
                    name = provider.get('shortName')
            assigners[identifier] = (org_id, name)
    return assigners


def share(count, total):
    return count / total if total else None


def window_counts(first_day, last_day, total, with_triples):
    return {
        'first_day': date.fromordinal(first_day).isoformat(),
        'last_day': date.fromordinal(last_day).isoformat(),
        'cves': total, 'with_nvd_vulnerable_triples': with_triples,
        'share_with_nvd_vulnerable_triples': share(with_triples, total),
    }


def dated_counts(records, kit, first_day, last_day):
    """Count day-close vulnerable triples and keep unknowns in the denominator."""
    catalogue = Counter()
    kit_counts = Counter()
    for record in records:
        if not first_day <= record.published <= last_day:
            continue
        products = facts_on(record, last_day).configurations
        for counts in (catalogue, kit_counts) if record.identifier in kit else (catalogue,):
            counts['total'] += 1
            counts['with_triples'] += bool(products)
            counts['unknown'] += products is None
    results = {}
    for name, counts in (('kit', kit_counts), ('catalogue', catalogue)):
        results[name] = window_counts(first_day, last_day, counts['total'], counts['with_triples'])
        results[name]['unknown_nvd_state'] = counts['unknown']
    return results


def cohort_metrics(total, kev, missing_assigner):
    return {'cves': total, 'kev_listed': kev, 'kev_share': share(kev, total),
            'unknown_assigner': missing_assigner, 'unknown_assigner_share': share(missing_assigner, total)}


def assigner_order(counts):
    return sorted(sorted(counts), key=counts.__getitem__, reverse=True)


def top_assigners(kit, scored, names, kit_total, scored_total):
    kit_top = assigner_order(kit)[:10]
    scored_top = assigner_order(scored)[:10]
    ordered = dict.fromkeys(scored_top + kit_top)
    rows = []
    for org_id in ordered:
        rows.append({
            'assigner_org_id': org_id, 'assigner': assigner_order(names[org_id])[0] if names[org_id] else org_id,
            'kit_rank': kit_top.index(org_id) + 1 if org_id in kit_top else None,
            'kit_count': kit[org_id], 'kit_share': share(kit[org_id], kit_total),
            'scored_rank': scored_top.index(org_id) + 1 if org_id in scored_top else None,
            'scored_count': scored[org_id], 'scored_share': share(scored[org_id], scored_total),
        })
    return rows


def final_counts(records, truth, assigners, first_day, last_day):
    """Use terminal vulnerable triples as in the recovery evaluation."""
    total = kev_total = kev_scored = unknown_total = unknown_scored = 0
    kit_assigners = Counter()
    scored_assigners = Counter()
    short_names = defaultdict(Counter)
    scored = set()
    for record in records:
        if not first_day <= record.published <= last_day:
            continue
        identifier = record.identifier
        total += 1
        has_truth = bool(truth[identifier])
        if has_truth:
            scored.add(identifier)
        kev = 0 < record.kev <= last_day
        kev_total += kev
        kev_scored += kev and has_truth
        org_id, name = assigners.get(identifier, (None, None))
        if not org_id:
            unknown_total += 1
            unknown_scored += has_truth
            continue
        kit_assigners[org_id] += 1
        if has_truth:
            scored_assigners[org_id] += 1
        if name:
            short_names[org_id][name] += 1
    result = window_counts(first_day, last_day, total, len(scored))
    result['kit'] = cohort_metrics(total, kev_total, unknown_total)
    result['scored'] = cohort_metrics(len(scored), kev_scored, unknown_scored)
    result['top_cna_assigners'] = top_assigners(kit_assigners, scored_assigners, short_names, total, len(scored))
    return result, scored


def audit_scored(path, first_day, last_day):
    scored = set()
    with gzip.open(path, 'rt') as handle:
        for line in handle:
            record = json.loads(line)
            if first_day <= record['day'] <= last_day and record['truth_count']:
                identifier = record['cve']
                if identifier in scored:
                    raise ValueError(f'Duplicate scored audit CVE {identifier}')
                scored.add(identifier)
    return scored

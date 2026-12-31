"""First committed CISA ADP exploitation signals in bounded CVE history."""
from collections import Counter
from datetime import date

from vulnasof.signals.files import sha256_file, write_json

CISA_ORG = '134c704f-9b21-4f2e-91b3-4a467353bcc0'


def cisa_containers(record):
    for container in record.get('containers', {}).get('adp', []):
        if container.get('providerMetadata', {}).get('orgId') == CISA_ORG:
            yield container


def exploitation_values(record):
    values = set()
    for container in cisa_containers(record):
        for metric in container.get('metrics', []):
            other = metric.get('other', {})
            if other.get('type', '').lower() != 'ssvc':
                continue
            content = other['content']
            if content.get('role') != 'CISA Coordinator':
                continue
            for option in content.get('options', []):
                if 'Exploitation' in option:
                    value = option['Exploitation'].lower()
                    if value not in ('none', 'poc', 'active'):
                        raise ValueError('Unknown ADP exploitation value: ' + value)
                    values.add(value)
    return values


def collect_first_signals(history, cutoff):
    """Commit UTC days, without assessment-timestamp or import backdating."""
    signals = {}
    counts = Counter()
    previous_day = 0
    with history.blobs() as read:
        for commit, day, cve, blob in history.changes():
            if cve is None:
                counts['commits_read'] += 1
                counts['commit_day_regressions'] += day < previous_day
                previous_day = day
                if counts['commits_read'] % 2000 == 0:
                    print('ADP commits', counts['commits_read'], 'versions', counts['record_versions_read'], flush=True)
                continue
            counts['record_versions_read'] += 1
            if blob is None:
                continue
            record = read(blob)
            if record['cveMetadata']['cveId'] != cve:
                raise ValueError('ADP record identifier disagrees with path')
            values = exploitation_values(record)
            if not values:
                continue
            counts['ssvc_record_versions'] += 1
            if day > cutoff:
                counts['versions_after_release_cutoff'] += 1
                continue
            entry = signals.setdefault(cve, {})
            for field, qualifies in (('active', 'active' in values),
                                     ('poc_or_active', bool(values & {'poc', 'active'}))):
                if qualifies and (field not in entry or day < entry[field]['day']):
                    entry[field] = {'day': day, 'commit': commit}
    summary = dict(counts, clone_path=str(history.directory), bound_commit=history.bound,
                   selected_commit=history.commit, clone_head_identifier_only=history.head,
                   cutoff=date.fromordinal(cutoff).isoformat())
    return signals, summary


def write_signals(destination, signals, summary):
    write_json(destination / 'adp_first_signals.json', signals)
    summary['cache_sha256'] = sha256_file(destination / 'adp_first_signals.json')
    write_json(destination / 'adp_history_summary.json', summary)

"""Offline, bounded CVE Program history. Never resolve an untrusted revision."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import re
import subprocess

from vulnasof.sources.affected_products import parse_record_affected
from vulnasof.sources.validation import utc_day

BOUND = 'a7a63eae47e4810785c55f3a3aaefe6bc0070f14'
RECORD_PATH = re.compile(r'cves/(?:[^/]+/)+(?P<cve>CVE-\d{4}-\d+)\.json$')


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def affected_value(record):
    """Full affected objects; update-only metadata is not a product change.

    Rejected/reserved records without publication dates still have a known
    committed value (usually empty). Publication is a separate visibility gate.
    """
    copy = dict(record, cveMetadata=dict(record['cveMetadata']))
    copy['cveMetadata'].setdefault('datePublished', '1970-01-01')
    _, parsed = parse_record_affected(copy)
    entries = []
    for entry in parsed['products']:
        entry = dict(entry)
        del entry['date_updated']
        entries.append(entry)
    return sorted(entries, key=encoded)


class BoundedHistory:
    def __init__(self, directory, commit=BOUND, *, bound=BOUND):
        self.directory = directory
        if not re.fullmatch('[0-9a-f]{40}', bound):
            raise ValueError('Bound must be a full commit hash')
        # Only walk ancestors of the trusted bound. In particular, do not inspect
        # HEAD's contents, timestamps or history to validate a requested commit.
        self.allowed = set(self.git('rev-list', bound).splitlines())
        if commit not in self.allowed:
            raise ValueError('Requested commit is outside the allowed bound')
        self.commit = commit
        self.bound = bound
        self.head = self.git('rev-parse', 'HEAD').strip()  # identifier only

    def git(self, *arguments):
        return subprocess.check_output(['git', '--no-replace-objects', '-c', 'protocol.allow=never', '--git-dir=' + str(self.directory), *arguments], text=True)

    def changes(self):
        command = ['git', '--no-replace-objects', '-c', 'protocol.allow=never', '--git-dir=' + str(self.directory), 'log', self.commit,
                   '--reverse', '--topo-order', '--root', '--no-renames', '--diff-merges=first-parent',
                   '--raw', '--no-abbrev', '--format=@%H %ct']
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
            commit = None
            for line in process.stdout:
                line = line.rstrip('\n')
                if line.startswith('@'):
                    commit, seconds = line[1:].split()
                    if commit not in self.allowed:
                        raise ValueError('History crossed the allowed bound')
                    day = datetime.fromtimestamp(int(seconds), timezone.utc).date().toordinal()
                    yield commit, day, None, None
                elif line.startswith(':'):
                    metadata, path = line.split('\t', 1)
                    match = RECORD_PATH.fullmatch(path)
                    if match:
                        fields = metadata.split()
                        yield commit, day, match['cve'], None if fields[4] == 'D' else fields[3]
            if process.wait():
                raise ValueError('git log failed')

    @contextmanager
    def blobs(self):
        with subprocess.Popen(['git', '--no-replace-objects', '-c', 'protocol.allow=never', '--git-dir=' + str(self.directory), 'cat-file', '--batch'],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
            try:
                def read(blob):
                    process.stdin.write((blob + '\n').encode())
                    process.stdin.flush()
                    header = process.stdout.readline().decode().split()
                    if len(header) != 3 or header[0] != blob or header[1] != 'blob':
                        raise ValueError('Expected a history blob')
                    data = process.stdout.read(int(header[2]))
                    if process.stdout.read(1) != b'\n':
                        raise ValueError('Invalid cat-file framing')
                    return json.loads(data)
                yield read
            finally:
                process.stdin.close()
            if process.wait():
                raise ValueError('git cat-file failed')


def index_history(connection, history):
    connection.executescript('''
        CREATE TABLE records(cve TEXT PRIMARY KEY, first_day INTEGER, publication INTEGER, first_commit TEXT, value TEXT, present INTEGER);
        CREATE TABLE points(cve TEXT, day INTEGER, sequence INTEGER, commit_id TEXT, value TEXT);
        CREATE INDEX point_order ON points(cve,day,sequence);
    ''')
    commits = changes = product_changes = regressions = 0
    previous_day = 0
    with history.blobs() as read:
        for commit, day, cve, blob in history.changes():
            if cve is None:
                commits += 1
                regressions += day < previous_day
                previous_day = day
                if commits % 2000 == 0:
                    connection.commit()
                    print(f'History commits {commits}; record versions {changes}; product changes {product_changes}', flush=True)
                continue
            changes += 1
            record = read(blob) if blob else None
            if record and record['cveMetadata']['cveId'] != cve:
                raise ValueError('Record identifier disagrees with path')
            value = encoded(affected_value(record) if record else None)
            row = connection.execute('SELECT value FROM records WHERE cve=?', (cve,)).fetchone()
            publication = None
            if record and record['cveMetadata'].get('datePublished'):
                publication = utc_day(record['cveMetadata']['datePublished'])
            if row is None:
                connection.execute('INSERT INTO records VALUES (?,?,?,?,?,?)', (cve, day, publication, commit, value, int(blob is not None)))
            else:
                connection.execute('UPDATE records SET value=?, present=?, publication=coalesce(publication,?) WHERE cve=?', (value, int(blob is not None), publication, cve))
            if row is None or row[0] != value:
                product_changes += 1
                connection.execute('INSERT INTO points VALUES (?,?,?,?,?)', (cve, day, changes, commit, value))
    connection.commit()
    return {'clone_path': str(history.directory), 'clone_head': history.head, 'bound_commit': history.bound, 'selected_commit': history.commit,
            'commits_read': commits, 'record_versions_read': changes, 'product_changes': product_changes,
            'commit_day_regressions': regressions}


def first_rule(first_day, published):
    if published is None:
        return 'publication_missing'
    if first_day < published:
        return 'committed_before_publication'
    return 'within_7_days' if first_day - published <= 7 else 'late_import_unknown_before_first'


def release_points(connection, cve, published, last_day):
    """Day close; no inferred backdating, including for late bulk imports."""
    daily = {}
    for day, value in connection.execute('SELECT day,value FROM points WHERE cve=? ORDER BY day,sequence', (cve,)):
        if day <= last_day:
            daily[max(day, published)] = json.loads(value)
    points = [(published, None)]
    for day, value in sorted(daily.items()):
        if points[-1][0] == day:
            points[-1] = (day, value)
        elif points[-1][1] != value:
            points.append((day, value))
    return points

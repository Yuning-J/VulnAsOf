"""The first-freeze specification and checks at the analysis boundary."""
from datetime import datetime, timezone
from importlib.metadata import version
import json
from pathlib import Path
import platform
import subprocess

from vulnasof.signals.files import sha256_file
from vulnasof.sources.validation import utc_day


def frozen_parameters():
    """Return every numerical and procedural choice for the first cohort."""
    return {'capacity_fraction': 0.15, 'inflow_window_days': 28, 'followup_days': 60,
            'analysis_day_rule': {'target': 50, 'minimum_days': 120, 'maximum_days': 240,
                                  'count_every_days': 1, 'day_zero': 'first_enrolment_day'},
            'replay_start_day': '2021-04-14', 'primary_design': 'continuous',
            'sensitivity_design': 'warmup', 'sensitivity_tests': False,
            'warmup_days': 56, 'two_tier': {'age_days': 3, 'severity': 9.0},
            'random_seeds': list(range(20261122, 20261142)), 'bootstrap_draws': 10000,
            'bootstrap_seed': 20261122, 'bootstrap_unit': 'week',
            'kev_first': True, 'kev_ties': 'Two-tier', 'include_public_rejected': True,
            'snapshot_scores': 'analysis_day_close', 'history_first_day': '2021-04-01',
            'missing_epss_days': ['2021-04-22', '2021-04-23', '2021-04-24', '2021-04-25',
                                  '2021-04-26', '2021-06-07', '2021-06-18', '2022-07-14', '2024-12-01']}


def frozen_policies():
    policies = ['Random', 'FIFO', 'Newest-first', 'EPSS', 'LEV', 'SSVC', 'SSVC-then-EPSS',
                'CVSS-NIST', 'CVSS-CNA', 'CVSS-CISA-ADP', 'CVSS-any', 'Snapshot-NIST',
                'Snapshot-CNA', 'Snapshot-any', 'Two-tier']
    for quota in range(0, 101, 10):
        policies.append(f'Fixed-quota-{quota}')
    return policies


def frozen_contrasts():
    return [['Snapshot-NIST', 'CVSS-NIST', 'coverage'], ['Two-tier', 'EPSS', 'coverage'],
            ['Two-tier', 'CVSS-any', 'coverage']]


def environment_versions():
    packages = {}
    for name in ('cvss', 'numpy', 'pandas'):
        packages[name] = version(name)
    return {'interpreter': platform.python_implementation(), 'python': platform.python_version(),
            'packages': packages}


def code_fingerprints(repository):
    """Pin all replay and replay-command Python sources, including new files."""
    fingerprints = {}
    for directory in ('vulnasof', 'experiments'):
        for path in sorted((repository / directory).rglob('*.py')):
            fingerprints[str(path.relative_to(repository))] = sha256_file(path)
    return fingerprints


def current_commit(repository):
    return subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repository, text=True).strip()


def validate_freeze(record, repository, protocol, historical_dry_run):
    """Reject changed code, environment, protocol or choices before building.

    A historical dry run permits uncommitted sources only when their hashes are
    pinned. A real analysis requires those exact sources in the frozen commit.
    """
    if record['code_commit'] != current_commit(repository):
        raise ValueError('Code commit differs from the frozen commit')
    if record['code_sha256'] != code_fingerprints(repository):
        raise ValueError('Code sources differ from the frozen fingerprints')
    if not historical_dry_run:
        status = subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all',
                                          '--', 'vulnasof', 'experiments'], cwd=repository, text=True)
        if status:
            raise ValueError('Analysis requires committed, unchanged replay sources')
    for field, expected in (('parameters', frozen_parameters()), ('policies', frozen_policies()),
                            ('contrasts', frozen_contrasts()), ('versions', environment_versions())):
        if record[field] != expected:
            raise ValueError(f'Frozen {field} differ from the executable specification')
    if record['protocol_sha256'] != sha256_file(protocol):
        raise ValueError('Protocol differs from its frozen digest')
    frozen_at = datetime.fromisoformat(record['freeze_time_utc'].replace('Z', '+00:00'))
    if frozen_at.tzinfo is None or frozen_at.utcoffset() != timezone.utc.utcoffset(frozen_at):
        raise ValueError('Freeze time must specify UTC')
    freeze_day = utc_day(record['freeze_day'])
    if frozen_at.date().toordinal() != freeze_day or utc_day(record['first_enrolment_day']) != freeze_day + 1:
        raise ValueError('Freeze day, timestamp and first enrolment day disagree')
    sources = record['input_sources']
    if set(sources) != {'nvd-feeds', 'nvd-history', 'epss', 'kev'}:
        raise ValueError('Freeze must specify all four input sources')
    for source in sources.values():
        if not source['url'] or '--latest-allowed-day' not in source['fetch_command']:
            raise ValueError('Each input source needs its URL and guarded fetch command')
    return freeze_day


def read_freeze(path):
    return json.loads(Path(path).read_text())

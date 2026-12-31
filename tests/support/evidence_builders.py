"""Small CVRF records and committed CVE history for evidence tests."""
import json
import os
import subprocess

from vulnasof.signals.files import sha256_file, write_json
from support.product_builders import product_release


def msrc_vulnerability(exploited=True, revisions=None):
    if revisions is None:
        revisions = [('2025-01-14', 'Information published.')]
    history = []
    for day, description in revisions:
        history.append({'Date': day + 'T08:00:00', 'Description': {'Value': description}})
    return {'CVE': 'CVE-2025-0001', 'ReleaseDateSpecified': False,
            'ReleaseDate': '0001-01-01T00:00:00', 'RevisionHistory': history,
            'Threats': [{'Type': 1, 'Description': {'Value': 'Publicly Disclosed:No;Exploited:' + ('Yes' if exploited else 'No')}}]}


def adp_record(value, provider='134c704f-9b21-4f2e-91b3-4a467353bcc0'):
    return {'cveMetadata': {'cveId': 'CVE-2025-0001'}, 'containers': {'adp': [
        {'providerMetadata': {'orgId': provider}, 'metrics': [{'other': {'type': 'ssvc',
            'content': {'role': 'CISA Coordinator', 'options': [{'Exploitation': value}]}}}]}]}}


def commit_record(root, value, day):
    if not (root / '.git').exists():
        subprocess.check_call(['git', 'init', '-q', str(root)])
        subprocess.check_call(['git', '-C', str(root), 'config', 'user.name', 'Evidence test'])
        subprocess.check_call(['git', '-C', str(root), 'config', 'user.email', 'offline@example.invalid'])
    path = root / 'cves/2025/0xxx/CVE-2025-0001.json'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value))
    subprocess.check_call(['git', '-C', str(root), 'add', '.'])
    environment = dict(os.environ, GIT_AUTHOR_DATE=day + 'T12:00:00Z', GIT_COMMITTER_DATE=day + 'T12:00:00Z')
    subprocess.check_call(['git', '-C', str(root), 'commit', '-qm', 'fixture'], env=environment)
    return subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip()


def schema5_release(root):
    release, digest, reader = product_release(root)
    manifest = json.loads((release / 'manifest.json').read_text())
    manifest['schema_version'] = 5
    for name in ('affected_history_rules.jsonl', 'affected_history_sources.json'):
        (release / name).write_text('{}\n')
        manifest['files'][name] = sha256_file(release / name)
    write_json(release / 'manifest.json', manifest)
    return release


def promote_to_schema7(release, parent_digest):
    """Mark a fixture release as carrying point-in-time EPSS, as schema 7 requires."""
    manifest = json.loads((release / 'manifest.json').read_text())
    manifest['schema_version'] = 7
    if 'raw_sources.json' not in manifest['files']:
        (release / 'raw_sources.json').write_text('{}\n')
        manifest['files']['raw_sources.json'] = sha256_file(release / 'raw_sources.json')
    manifest['point_in_time_epss'] = {'parent_manifest_sha256': parent_digest, 'raw_epss_files_verified': 1}
    write_json(release / 'manifest.json', manifest)

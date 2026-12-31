"""Load the commit-bound affected fields and pinned cutoff matching inputs."""
import json
from pathlib import Path

from experiments.decision_chain_inputs import LAST, load_matching_inputs
from vulnasof.matching.records import affected_names
from vulnasof.sources.cve_record_history import BoundedHistory, RECORD_PATH, affected_value


def read_bound_affected(history, cohort):
    """Read only cohort blobs from the selected commit tree, keyed by CVE ID."""
    affected = {}
    tree = history.git('ls-tree', '-r', history.commit, 'cves')
    with history.blobs() as read_blob:
        for entry in tree.splitlines():
            metadata, path = entry.split('\t', 1)
            match = RECORD_PATH.fullmatch(path)
            if match is None or match['cve'] not in cohort:
                continue
            identifier = match['cve']
            _, object_type, digest = metadata.split()
            if object_type != 'blob' or identifier in affected:
                raise ValueError(f'Unexpected terminal CVE tree entry: {path}')
            record = read_blob(digest)
            if record['cveMetadata']['cveId'] != identifier:
                raise ValueError(f'Terminal record identifier differs from its path: {path}')
            affected[identifier] = affected_names(affected_value(record))
    return affected


def load_terminal_inputs(reader, stage2, chain, cohort):
    """Use the existing Stage-2 projection and the actual cvelistV5 bound tree."""
    records, dictionary, named, digests = load_matching_inputs(reader, stage2)
    archived_pins = json.loads((chain / 'inputs.json').read_text())
    if archived_pins['release_manifest_sha256'] != reader.digest or archived_pins['stage2'] != digests:
        raise ValueError('Terminal matcher and archived chain use different input pins')
    inventory_archive = json.loads((chain / 'inventories.json').read_text())
    groups = {'sampled': inventory_archive['sampled'], 'named': inventory_archive['named']}
    if groups['named'] != named or len(named) != 3 or len(groups['sampled']) != 200:
        raise ValueError('Saved inventories differ from the fixed design')
    if max(dictionary.entries.values()) > LAST:
        raise ValueError('Stage-2 dictionary extends beyond the cutoff')

    source = reader.manifest['affected_history']
    commit = source['bound_commit']
    if commit != source['selected_commit']:
        raise ValueError('Release selected a commit other than its affected-products bound')
    history = BoundedHistory(Path(source['clone_path']), commit, bound=commit)
    affected = read_bound_affected(history, cohort)
    commit_day = history.git('show', '-s', '--format=%cI', commit).strip()
    provenance = {'release_manifest_sha256': reader.digest, 'stage2': digests, 'cvelistV5_bound_commit': commit,
                  'cvelistV5_commit_time': commit_day, 'cvelistV5_cohort_records': len(affected),
                  'cvelistV5_missing_cohort_records': len(cohort) - len(affected),
                  'dictionary_triples': len(dictionary.entries)}
    return records, dictionary, affected, groups, provenance

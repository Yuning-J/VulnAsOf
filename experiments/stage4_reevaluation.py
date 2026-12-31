"""Run all fixed stage-4 evaluations from pinned, read-only local sources."""
import argparse
import json

import numpy as np

from experiments import stage4_jacobs, stage4_koscinski, stage4_martinuz, stage4_vulrg, stage4_supplement
from experiments.stage4_common import DESTINATION, RELEASE
from vulnasof.labels.store import read_labels
from vulnasof.reevaluation.score_lookup import ScoreLookup
from vulnasof.reevaluation.vector_lookup import VectorLookup
from vulnasof.signals.files import write_json
from vulnasof.signals.reader import SignalReader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', default='ABCD')
    parser.add_argument('--release-sha256', required=True)
    arguments = parser.parse_args()
    if any(letter not in 'ABCD' for letter in arguments.objects):
        parser.error('Objects must be A, B, C or D')
    DESTINATION.mkdir(parents=True, exist_ok=True)
    reader = SignalReader(RELEASE, arguments.release_sha256)
    if reader.manifest['schema_version'] != 7:
        raise ValueError('Stage 4 requires point-in-time EPSS from schema 7')
    lookup = ScoreLookup(reader)
    labels = read_labels(RELEASE)
    provenance_path = DESTINATION / 'provenance.json'
    provenance = json.loads(provenance_path.read_text())['sources'] if provenance_path.exists() else {}
    vectors = VectorLookup(RELEASE, lookup) if 'C' in arguments.objects or 'D' in arguments.objects else None
    if 'A' in arguments.objects:
        stage4_koscinski.run_microsoft(reader, lookup, labels, provenance)
        stage4_koscinski.run_kev_history(reader, lookup, labels)
        stage4_supplement.run(reader)
    if 'B' in arguments.objects:
        stage4_jacobs.run(reader, lookup, labels, provenance)
    if 'C' in arguments.objects:
        stage4_martinuz.run(reader, lookup, vectors, labels, provenance)
    if 'D' in arguments.objects:
        stage4_vulrg.run(reader, lookup, vectors, labels, provenance)
    write_json(provenance_path, {'start_commit': '92144da',
        'release_manifest_sha256': reader.digest, 'verified_release_files': reader.manifest['files'], 'sources': provenance,
        'raw_epss_files_verified': reader.manifest['point_in_time_epss']['raw_epss_files_verified'],
        'numpy': np.__version__, 'network': False, 'bootstrap_draws': 10000, 'bootstrap_seed': 20261123})


if __name__ == '__main__':
    main()

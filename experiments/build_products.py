"""Build a schema-4 product release entirely from pinned local inputs."""
import argparse
from pathlib import Path
import sqlite3

from vulnasof.signals.files import write_json
from vulnasof.signals.products import build_product_release, index_product_inputs
from vulnasof.signals.reader import SignalReader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--parent', type=Path, required=True)
    parser.add_argument('--parent-digest', required=True)
    parser.add_argument('--feeds', type=Path, required=True)
    parser.add_argument('--history', type=Path, required=True)
    parser.add_argument('--history-provenance', type=Path, required=True)
    parser.add_argument('--cve-archive', type=Path, required=True)
    parser.add_argument('--cve-provenance', type=Path, required=True)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--destination', type=Path, required=True)
    arguments = parser.parse_args()
    arguments.destination.mkdir(parents=True, exist_ok=True)
    reader = SignalReader(arguments.parent, arguments.parent_digest)
    database_path = arguments.destination / 'products.sqlite'
    if database_path.exists():
        raise ValueError('Product database already exists')
    with sqlite3.connect(database_path) as connection:
        sources = index_product_inputs(connection, reader, arguments.feeds, arguments.history,
                                       arguments.history_provenance, arguments.cve_archive,
                                       arguments.cve_provenance, arguments.commit)
        write_json(arguments.destination / 'input_sources.json', sources)
        digest = build_product_release(reader, arguments.destination / 'release', connection, sources)
    print('Manifest SHA-256: ' + digest, flush=True)


if __name__ == '__main__':
    main()

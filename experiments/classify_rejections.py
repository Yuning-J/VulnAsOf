"""Audit rejected CVEs using a locally built snapshot and archived history."""
import argparse
from pathlib import Path

from vulnasof.sources.rejections import classify_rejections


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--snapshot', type=Path, required=True)
    parser.add_argument('--history', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    options = parser.parse_args()
    classify_rejections(options.snapshot, options.history, options.output)


if __name__ == '__main__':
    main()

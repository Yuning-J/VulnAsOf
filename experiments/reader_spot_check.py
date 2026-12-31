"""Seeded spot check of the public reader against raw archives.

For sampled decision days, EPSS values served by SignalReader.view are compared
with the raw FIRST file the release names as that day's source, and KEV
membership with the dateAdded fields of the KEV catalogue. The reader must also
refuse days outside its window, hide CVEs before their publication day, and
reject a release whose manifest digest differs from the expected one.
"""
import argparse
import csv
import datetime
import gzip
import json
from pathlib import Path

import numpy as np

from vulnasof.signals.files import write_json
from vulnasof.signals.reader import SignalReader


def read_epss_file(path):
    """Map CVE identifier to its float32 score in one raw FIRST daily file.

    Files from 2022 onward start with a '#model_version' comment line; earlier
    files start directly with the header.
    """
    scores = {}
    with gzip.open(path, 'rt') as epss_file:
        lines = []
        for line in epss_file:
            if not line.startswith('#'):
                lines.append(line)
        for row in csv.DictReader(lines):
            scores[row['cve']] = np.float32(float(row['epss']))
    return scores


def read_kev_days(path):
    listing_days = {}
    for vulnerability in json.loads(path.read_text())['vulnerabilities']:
        listing_days[vulnerability['cveID']] = datetime.date.fromisoformat(vulnerability['dateAdded']).toordinal()
    return listing_days


def raises_value_error(reader, day):
    try:
        reader.view(day)
    except ValueError:
        return True
    return False


def check_refusals(reader, release, rng, published, sample_size):
    first_day = reader.manifest['first_day']
    last_day = reader.manifest['last_day']
    hidden = 0
    candidates = np.flatnonzero(published > first_day)
    sampled = rng.choice(candidates, size=sample_size, replace=False)
    for column in sampled[np.argsort(published[sampled], kind='stable')]:
        view = reader.view(int(published[column]) - 1)
        if column not in set(view.columns.tolist()):
            hidden += 1
    reader.reset()
    try:
        SignalReader(release, expected_digest='0' * 64)
        wrong_digest_rejected = False
    except ValueError:
        wrong_digest_rejected = True
    return {'day_after_window_refused': raises_value_error(reader, last_day + 1),
            'day_before_window_refused': raises_value_error(reader, first_day - 1),
            'hidden_before_publication': hidden, 'publication_checks': sample_size,
            'wrong_digest_rejected': wrong_digest_rejected}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('release', type=Path)
    parser.add_argument('epss_directory', type=Path)
    parser.add_argument('kev_catalogue', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--seed', type=int, default=20261201)
    parser.add_argument('--days', type=int, default=200)
    parser.add_argument('--cves-per-day', type=int, default=5)
    arguments = parser.parse_args()
    arguments.destination.mkdir(parents=True, exist_ok=False)
    reader = SignalReader(arguments.release)
    rng = np.random.default_rng(arguments.seed)
    first_day = reader.manifest['first_day']
    last_day = reader.manifest['last_day']
    listing_days = read_kev_days(arguments.kev_catalogue)
    days = np.sort(rng.integers(first_day, last_day + 1, size=arguments.days))
    epss_checks = epss_mismatches = kev_checks = kev_mismatches = 0
    mismatches = []
    for day in days:
        day = int(day)
        view = reader.view(day)
        source_day = datetime.date.fromordinal(reader.epss_metadata[day - first_day]['source_day'])
        raw_scores = read_epss_file(arguments.epss_directory / f'epss_scores-{source_day.isoformat()}.csv.gz')
        positions = rng.choice(len(view.columns), size=arguments.cves_per_day, replace=False)
        listed_positions = np.flatnonzero(reader.listings[view.columns] > 0)
        kev_positions = rng.choice(listed_positions, size=arguments.cves_per_day, replace=False)
        for position in positions:
            identifier = str(view.identifiers[position])
            expected = raw_scores.get(identifier, np.float32(-1))
            epss_checks += 1
            if np.float32(view.epss[position]) != expected:
                epss_mismatches += 1
                mismatches.append(['epss', identifier, day, float(view.epss[position]), float(expected)])
        for position in np.concatenate([positions, kev_positions]):
            identifier = str(view.identifiers[position])
            expected = identifier in listing_days and listing_days[identifier] <= day
            kev_checks += 1
            if bool(view.kev[position]) != expected:
                kev_mismatches += 1
                mismatches.append(['kev', identifier, day, bool(view.kev[position]), expected])
    with np.load(arguments.release / 'catalog.npz', allow_pickle=False) as catalog:
        published = catalog['published']
    refusals = check_refusals(reader, arguments.release, rng, published, 100)
    write_json(arguments.destination / 'summary.json', {
        'release_manifest_sha256': reader.digest, 'seed': arguments.seed,
        'epss': {'checks': epss_checks, 'mismatches': epss_mismatches},
        'kev': {'checks': kev_checks, 'mismatches': kev_mismatches},
        'refusals': refusals, 'mismatch_examples': mismatches[:50]})


if __name__ == '__main__':
    main()

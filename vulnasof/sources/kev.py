"""Read unique dated KEV listings, bounded by the analysis horizon."""
import csv

from vulnasof.sources.validation import cve_identifier, utc_day


def read_kev(path, last_day):
    listings = {}
    with path.open(newline='', encoding='utf-8-sig') as kev_file:
        for entry in csv.DictReader(kev_file):
            identifier = cve_identifier(entry['cveID'])
            listing_day = utc_day(entry['dateAdded'])
            if identifier in listings:
                raise ValueError(f'Duplicate KEV listing: {identifier}')
            if listing_day <= last_day:
                listings[identifier] = listing_day
    return listings

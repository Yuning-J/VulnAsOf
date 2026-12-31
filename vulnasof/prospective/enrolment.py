"""Publication/KEV-only cohort counting, independent of releases and policies."""
from datetime import date

from vulnasof.sources.kev import read_kev
from vulnasof.sources.nvd_feeds import feed_paths, feed_provenance, read_feed
from vulnasof.sources.validation import cve_identifier, utc_day


def read_publications(feeds):
    """Read only CVE identifiers and publication dates; the modified feed wins.

    Feed envelopes and byte provenance are validated by the existing reader.
    No status, scores, descriptions, history or policy outputs are inspected.
    """
    publications = {}
    entries = feed_provenance(feeds)
    for path in feed_paths(feeds):
        page, digest = read_feed(path, entries[path.name])
        for wrapper in page['vulnerabilities']:
            cve = wrapper['cve']
            publications[cve_identifier(cve['id'])] = utc_day(cve['published'])
    return publications


def count_enrolment(publications, listings, freeze_day, counting_day, followup_days=60):
    """Count addressable listings within completed, inclusive follow-up windows."""
    if counting_day <= freeze_day:
        raise ValueError('Counting day must be after the freeze day')
    identifiers = []
    first_day = freeze_day + 1
    for identifier, listing_day in listings.items():
        published = publications.get(identifier)
        if published is None or published < first_day or published + followup_days > counting_day:
            continue
        if published < listing_day <= min(published + followup_days, counting_day):
            identifiers.append(identifier)
    return {'freeze_day': str(date.fromordinal(freeze_day)),
            'first_enrolment_day': str(date.fromordinal(first_day)),
            'counting_day': str(date.fromordinal(counting_day)),
            'days_since_enrolment': counting_day - first_day,
            'followup_days': followup_days, 'addressable_complete_kev_cves': len(identifiers),
            'identifiers': sorted(identifiers)}


def count_local(feeds, kev, freeze_day, counting_day):
    """Count a local archive, restricting KEV listings to the counting day."""
    return count_enrolment(read_publications(feeds), read_kev(kev, counting_day), freeze_day, counting_day)


def analysis_day(publications, listings, freeze_day, rule, followup_days):
    """Find the first eligible daily count, with the mandatory day-240 stop."""
    first_day = freeze_day + 1
    for elapsed in range(rule['minimum_days'], rule['maximum_days'] + 1):
        counting_day = first_day + elapsed
        count = count_enrolment(publications, listings, freeze_day, counting_day, followup_days)
        if count['addressable_complete_kev_cves'] >= rule['target'] or elapsed == rule['maximum_days']:
            return counting_day, count

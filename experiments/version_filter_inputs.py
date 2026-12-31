"""Recover versioned NVD truth and the two fixed, creation-dated dictionary versions."""
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import dataclass
from datetime import date
import json
import operator
from pathlib import Path
import re
import sqlite3
import tarfile

from experiments.check_products import point_groups
from experiments.decision_chain_inputs import LAST, SAMPLE_LAST, project_truth, verify_file
from vulnasof.matching.identifier_candidates import has_unescaped_wildcard
from vulnasof.matching.records import value_on
from vulnasof.sources.products import cpe_product

BOUNDS = {
    'versionStartIncluding': operator.ge, 'versionStartExcluding': operator.gt,
    'versionEndIncluding': operator.le, 'versionEndExcluding': operator.lt,
}
CREATED = re.compile(rb'"created":"(\d{4}-\d{2}-\d{2})T')
NAME = re.compile(rb'"cpeName":("(?:[^"\\]|\\.)*")')
CPE_FIELD = re.compile(r'(?:\\.|[^:\\])+')
CUTOFF = date.fromordinal(LAST).isoformat()
YEAR_END = date.fromordinal(SAMPLE_LAST).isoformat().encode()


@dataclass(frozen=True)
class Versions:
    case: str
    highest: str | None = None
    lowest: str | None = None


def version_field(criteria):
    """Keep CPE escapes intact, including escaped colons and literal wildcards."""
    fields = CPE_FIELD.findall(criteria)
    if len(fields) != 13 or fields[:2] != ['cpe', '2.3']:
        raise ValueError(f'Invalid CPE: {criteria!r}')
    return fields[5]


def literal(field):
    return re.sub(r'\\(.)', r'\1', field).casefold()


def version_key(version):
    """Natural order on literal versions, with spelling breaking numeric ties."""
    if not version:
        raise ValueError('Empty version')
    version = version.casefold()
    tokens = []
    for part in re.findall(r'[0-9]+|[^0-9]+', version):
        if '0' <= part[0] <= '9':
            tokens.append((1, int(part)))
        else:
            tokens.append((0, part))
    return tuple(tokens), version


def choose_versions(fields):
    """Logical ANY and NA are not releases. A pattern cannot identify one installation."""
    concrete = set()
    for field in fields:
        if field in ('*', '-'):
            continue
        if not field or has_unescaped_wildcard(field):
            return Versions('unorderable')
        concrete.add(literal(field))
    if not concrete:
        return Versions('no_version')
    ordered = sorted(concrete, key=version_key)
    return Versions('fixed', ordered[-1], ordered[0])


def admits(match, fixed):
    """Apply every restriction on a vulnerable CPE. None keeps triple-only truth."""
    if not match['vulnerable']:
        return False
    if fixed is None:
        return True
    field = version_field(match['criteria'])
    if field == '-':
        return False
    if field != '*' and literal(field) != fixed.casefold():
        return False
    for bound, compare in BOUNDS.items():
        if bound in match and not compare(version_key(fixed), version_key(literal(match[bound]))):
            return False
    return True


def dictionary_fields(chunk):
    """Read only the creation date and, for eligible rows, the CPE name in the pinned compact JSON."""
    for entry in chunk.split(b'{"cpe":{')[1:]:
        created = CREATED.search(entry)
        if created is None:
            raise ValueError('Dictionary entry lacks a creation date')
        if created[1] <= YEAR_END:
            yield created[1], json.loads(NAME.search(entry)[1])
        else:
            yield None, None


def dictionary_versions(stage2, dictionary, owners):
    """Revisit the same raw dictionary because the Stage-2 cache collapses versions."""
    artifacts = json.loads((stage2 / 'artifacts.json').read_text())['outputs']
    path = stage2 / 'dictionary_provenance.json'
    verify_file(path, artifacts[path.name]['sha256'])
    source = json.loads(path.read_text())
    archive_path = Path(source['source'])
    digest = verify_file(archive_path, source['provenance'][0]['sha256'])
    fields = defaultdict(set)
    earliest = {}
    count = 0
    with tarfile.open(archive_path, 'r|gz') as archive:
        for member in archive:
            if not member.isfile() or not member.name.endswith('.json'):
                continue
            with archive.extractfile(member) as handle:
                for created, name in dictionary_fields(handle.read()):
                    count += 1
                    if name is None:
                        continue
                    product = cpe_product(name)
                    if product in owners:
                        earliest[product] = min(earliest.get(product, created), created)
                        fields[product].add(version_field(name))
    if count != source['entries']:
        raise ValueError('Incomplete raw dictionary')
    versions = {}
    for product in owners:
        day = dictionary.entries.get(product)
        expected = date.fromordinal(day).isoformat().encode() if day and day <= SAMPLE_LAST else None
        if earliest.get(product) != expected:
            raise ValueError(f'Dated triple differs from Stage 2: {product}')
        versions[product] = choose_versions(fields[product])
    return versions, digest


def owned_matches(roots, owners):
    """Keep all alternatives for each owned triple, including repeated matches in AND nodes."""
    pending = list(roots or [])
    while pending:
        node = pending.pop()
        pending.extend(node['children'])
        for match in node['matches']:
            product = tuple(match['product'])
            if match['vulnerable'] and product in owners:
                if cpe_product(match['criteria']) != product:
                    raise ValueError('Configuration product and criteria differ')
                field = version_field(match['criteria'])
                if field != '*' and has_unescaped_wildcard(field):
                    raise ValueError('Unexpected partial version pattern in final matches')
                for key in BOUNDS:
                    if key in match and not match[key]:
                        raise ValueError('Missing terminal bound')
                yield product, match


def check_index(connection, column, roots):
    """Cross-check the cut-off tree against Stage 1's canonical raw NVD index, read-only."""
    row = connection.execute(
        'SELECT value FROM configurations WHERE column_id=? AND substr(modified,1,10)<=?', (column, CUTOFF)
    ).fetchone()
    if row is not None:
        if json.loads(row[0]) != roots:
            raise ValueError(f'Final configuration tree differs at column {column}')
        return 'raw_tree'
    # A CVE-level modification need not be a configuration change. Require the complete
    # indexed event history to be in bounds and the sole CPE addition to equal the tree.
    count, = connection.execute('SELECT count(*) FROM events WHERE column_id=?', (column,)).fetchone()
    events = connection.execute(
        'SELECT details FROM events WHERE column_id=? AND substr(created,1,10)<=?', (column, CUTOFF)
    ).fetchall()
    edits = []
    for details, in events:
        for detail in json.loads(details):
            if detail['kind'] == 'CPE Configuration':
                edits.append(detail)
    if (len(events) != count or len(edits) != 1 or edits[0]['error'] or edits[0]['action'] != 'Added'
            or edits[0]['new'] != roots):
        raise ValueError(f'Cannot establish final version restrictions at column {column}')
    return 'complete_history'


def recover_matches(release, stage2, index, cohort, owners):
    """Require exact equality per CVE and triple before collapsing to inventory pairs."""
    product_index = {}
    for product in owners:
        product_index[product] = [product]
    expected, _ = project_truth(stage2 / 'final_truth.jsonl', cohort, product_index)
    columns = set(cohort.values())
    actual = defaultdict(dict)
    matches = []
    counts = Counter()
    with closing(sqlite3.connect(f'{index.as_uri()}?mode=ro&immutable=1', uri=True)) as connection:
        for column, points in point_groups(release / 'configurations.jsonl'):
            if column not in columns:
                continue
            roots = value_on(points, LAST)
            relevant = list(owned_matches(roots, owners))
            if not relevant:
                continue
            counts[check_index(connection, column, roots)] += 1
            for product, match in relevant:
                actual[product][column] = None
                matches.append((column, product, match))
                if any(key in match for key in BOUNDS):
                    counts['bounded'] += 1
                elif version_field(match['criteria']) == '*':
                    counts['unrestricted'] += 1
                elif version_field(match['criteria']) == '-':
                    counts['not_applicable'] += 1
                else:
                    counts['exact'] += 1
    if actual != expected:
        raise ValueError('Final vulnerable CVE/product intersections differ from pinned Stage-2 truth')
    return matches, counts


def inventory_truth(matches, owners, versions=None):
    """An inventory/CVE pair counts once if any owned match admits its fixed version."""
    truth = defaultdict(dict)
    for column, product, match in matches:
        fixed = versions[product] if versions is not None else None
        if admits(match, fixed):
            for inventory in owners[product]:
                truth[inventory][column] = None
    return truth

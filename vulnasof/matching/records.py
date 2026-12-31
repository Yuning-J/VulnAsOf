"""Reduced dated facts used by the matching experiment, without labels in methods."""
from dataclasses import dataclass

from vulnasof.matching.types import Facts


@dataclass
class ProductRecord:
    column: int
    identifier: str
    published: int
    configurations: list
    affected: list
    rejected: int
    pauses: list
    kev: int
    evidence: int
    final_products: frozenset | None = None

    @property
    def truth(self):
        return self.final_products if self.final_products is not None else self.configurations[-1][1]


def facts_on(record, day):
    if day < record.published or (record.rejected and day >= record.rejected):
        return Facts(frozenset(), ())
    for retired, resumed in record.pauses:
        if retired <= day < resumed:
            return Facts(frozenset(), ())
    return Facts(value_on(record.configurations, day), value_on(record.affected, day))


def value_on(points, day):
    value = None
    for effective, current in points:
        if effective > day:
            break
        value = current
    return value


def vulnerable_products(roots):
    if roots is None:
        return None
    products = set()
    pending = list(roots)
    while pending:
        node = pending.pop()
        pending.extend(node['children'])
        for match in node['matches']:
            if match['vulnerable']:
                products.add(tuple(match['product']))
    return frozenset(products)


def affected_names(entries):
    if entries is None:
        return None
    names = set()
    for entry in entries:
        affected = entry['affected']
        if affected.get('defaultStatus') != 'affected' and not any(version.get('status') == 'affected' for version in affected.get('versions', ())):
            continue
        vendor, product = affected.get('vendor', ''), affected.get('product', '')
        if not isinstance(vendor, str) or not isinstance(product, str):
            raise ValueError('Non-string affected product name')
        names.add((vendor, product))
    return tuple(sorted(names))

"""Conservative name transformations shared by recovery and retrieval."""
import re
from functools import lru_cache

from vulnasof.matching.names import normalize


def strip_vendor(vendor, product):
    """Strip a repeated normalized vendor prefix without erasing the product."""
    vendor_name = normalize(vendor, True)
    product_name = normalize(product)
    if vendor_name and product_name.startswith(vendor_name) and len(product_name) > len(vendor_name):
        return product_name[len(vendor_name):]
    return product_name


def strip_qualifiers(product):
    """Remove explicit version tails, dotted versions, and series/firmware words.

    Bare model numbers and release years remain product identity components.
    """
    product = re.sub(r'\b(?:version|versions|ver|v)\s*\d[\w.\-]*.*$', '', product, flags=re.I)
    product = re.sub(r'\s+\d+(?:\.\d+)+(?:[\w.\-]*)\s*$', '', product)
    return re.sub(r'\b(?:series|firmware)\b', '', product.replace('_', ' '), flags=re.I)


@lru_cache(maxsize=100000)
def product_key(vendor, product, prefix=True, qualifiers=True):
    if qualifiers:
        product = strip_qualifiers(product)
    return strip_vendor(vendor, product) if prefix else normalize(product)


def usable_names(names):
    """Discard incomplete names and known placeholders, retaining original text."""
    usable = []
    for vendor, product in names or ():
        if normalize(vendor, True) and normalize(product):
            usable.append((vendor, product))
    return usable


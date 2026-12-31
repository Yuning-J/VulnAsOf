"""Shared contracts for dated product matchers."""
from dataclasses import dataclass
from typing import Protocol

Product = tuple[str, str, str]


@dataclass(frozen=True)
class Facts:
    configurations: frozenset[Product] | None
    affected: tuple[tuple[str, str], ...] | None


@dataclass(frozen=True)
class Matches:
    products: frozenset[Product]
    unknown: bool = False


class Matcher(Protocol):
    name: str

    def match(self, facts: Facts, day: int) -> Matches: ...

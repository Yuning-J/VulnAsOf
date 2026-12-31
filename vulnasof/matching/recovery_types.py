"""Dated text facts and alias observations; labels never enter matching facts."""
from dataclasses import dataclass

from vulnasof.matching.types import Facts


@dataclass(frozen=True)
class RecoveryFacts(Facts):
    description: str | None = None
    identifier: str = ''


@dataclass(frozen=True)
class AliasObservation:
    day: int
    identifier: str
    published: int
    key: tuple[str, str]
    products: frozenset

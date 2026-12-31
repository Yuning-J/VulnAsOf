"""Transport replies, completed downloads, and archived provenance records."""
from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class HttpReply:
    status_code: int
    content: bytes


@dataclass(frozen=True)
class Download:
    content: bytes
    retrieved_at: datetime


@dataclass(frozen=True)
class ProvenanceEntry:
    relative_path: str
    url: str
    retrieved_at: str
    sha256: str
    byte_count: int

"""Data model: severities, findings, and per-bucket results."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RANKS[self]

    @classmethod
    def parse(cls, value: str) -> "Severity":
        return cls(value.strip().lower())


_RANKS = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class State(str, Enum):
    NOT_FOUND = "not_found"
    EXISTS_PRIVATE = "exists_private"
    PUBLIC_LISTING = "public_listing"
    PUBLIC_READ = "public_read"
    EXISTS = "exists"          # exists; exposure not fully determined
    UNKNOWN = "unknown"        # network / unexpected response


@dataclass
class Finding:
    id: str
    title: str
    severity: Severity
    evidence: str
    fix: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class BucketResult:
    provider: str
    name: str
    state: State = State.UNKNOWN
    findings: list[Finding] = field(default_factory=list)
    object_keys: list[str] = field(default_factory=list)  # sample from listing
    notes: list[str] = field(default_factory=list)

    @property
    def max_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def to_dict(self) -> dict:
        return {
            "provider": self.provider,
            "name": self.name,
            "state": self.state.value,
            "max_severity": self.max_severity.value,
            "object_keys_sample": list(self.object_keys),
            "notes": list(self.notes),
            "findings": [f.to_dict() for f in self.findings],
        }

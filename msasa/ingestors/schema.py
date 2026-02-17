from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet


@dataclass(frozen=True)
class CanonicalRecord:
    """
    Canonical row format for MSASA.

    Every ingestor must convert arbitrary input rows into:
      Source, Relationship, Target

    Optional fields are retained in `attributes` for plugins (e.g., evidence,
    environment, confidence, timestamps, privilege level).
    """
    source: str
    relationship: str
    target: str

    source_type: str = "unknown"
    target_type: str = "unknown"

    labels: FrozenSet[str] = field(default_factory=frozenset)
    attributes: Dict[str, Any] = field(default_factory=dict)

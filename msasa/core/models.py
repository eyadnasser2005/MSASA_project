from __future__ import annotations

from dataclasses import dataclass, field
from typing import FrozenSet, Tuple, Sequence, List


@dataclass(frozen=True)
class Node:
    """
    Graph node (identity, role, host, app, group, resource, etc.).
    """
    id: str
    type: str
    labels: FrozenSet[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class Edge:
    """
    Directed relationship in the identity perimeter.
    """
    source: str
    target: str
    relationship_type: str


@dataclass(frozen=True)
class Finding:
    """
    Output of the analysis engine for one risky transitive path.
    """
    path: Tuple[str, ...]  # ordered node IDs from source -> target
    risk_score: float
    nist_violations: Tuple[str, ...]  # e.g., ("PR.AC", "DE.AE")

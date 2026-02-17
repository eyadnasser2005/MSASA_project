from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Set, Tuple, Optional

import numpy as np
import networkx as nx


def _clamp(x: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, x))


@dataclass
class RiskEvaluator:
    """
    Transitive risk math for MSASA.

    Two core signals:
    1) Blast Radius: how many "critical" assets are reachable from an identity.
    2) Path Severity: how risky a given privilege chain is (relationship weights + hops).

    Notes:
    - This class is graph-first and data-agnostic.
    - "Critical" is determined by node attributes (labels, criticality tag, etc.).
    """
    graph: nx.DiGraph

    # Relationship weights (0..10). Higher => more dangerous privilege.
    # You can extend this set without changing the engine.
    relationship_weights: Dict[str, float] = None

    # How to detect critical assets:
    # default: node attribute "labels" includes "CRITICAL" (case-insensitive)
    critical_label: str = "CRITICAL"

    def __post_init__(self) -> None:
        if self.relationship_weights is None:
            self.relationship_weights = {
                # high impact privilege changes
                "PASSWORD_RESET": 9.5,
                "CAN_IMPERSONATE": 9.5,
                "CAN_ASSUME": 9.0,
                "ADMIN_OF": 9.0,
                "WRITE_POLICY": 8.5,
                "TOKEN_EXCHANGE": 8.0,

                # lateral movement
                "RDP_TO": 7.0,
                "SSH_TO": 7.0,

                # membership/role grants
                "MEMBER_OF": 6.0,
                "HAS_ACCESS": 6.0,

                # lower impact access
                "WRITE": 5.0,
                "READ": 3.0,

                # default fallback handled separately
            }

    # -----------------------------
    # Critical asset detection
    # -----------------------------
    def _is_critical_node(self, node_id: str) -> bool:
        attrs = self.graph.nodes.get(node_id, {})
        labels = attrs.get("labels", [])
        # labels may be list[str] or set or other; normalize defensively
        try:
            for lbl in labels:
                if str(lbl).strip().upper() == self.critical_label.upper():
                    return True
        except TypeError:
            pass

        # Optional alternate flag
        if str(attrs.get("critical", "")).strip().lower() in ("true", "1", "yes"):
            return True

        return False

    def critical_reachable(self, reachable_nodes: Iterable[str]) -> List[str]:
        return [n for n in reachable_nodes if self._is_critical_node(n)]

    # -----------------------------
    # Blast Radius
    # -----------------------------
    def calculate_blast_radius(self, reachable_nodes: Iterable[str]) -> float:
        """
        Blast radius score (0..10):
        - The more critical assets reachable, the higher the score.
        - Uses a saturating curve so it doesn't grow unbounded.

        Default behavior:
        - 0 critical reachable => 0
        - ~1-2 critical reachable => moderate
        - Many critical reachable => approaches 10
        """
        crit = self.critical_reachable(reachable_nodes)
        k = float(len(crit))

        if k <= 0:
            return 0.0

        # Saturating curve using exponential: score = 10 * (1 - exp(-k / s))
        # s controls how quickly it saturates. s=3 means ~7.0 score at ~3 critical nodes.
        s = 3.0
        score = 10.0 * (1.0 - float(np.exp(-k / s)))
        return round(_clamp(score, 0.0, 10.0), 2)

    # -----------------------------
    # Path Severity
    # -----------------------------
    def path_severity_score(self, path: List[str]) -> float:
        """
        Path severity score (0..10) based on:
        - Relationship weights along edges (higher is worse)
        - Hop count penalty (more hops slightly reduces plausibility)

        Interpretation:
        - Short path with high-priv edges => high score
        - Long chain of low-priv edges => lower score
        """
        if not path or len(path) < 2:
            return 0.0

        hop_count = len(path) - 1
        edge_weights: List[float] = []

        for i in range(hop_count):
            u, v = path[i], path[i + 1]
            if not self.graph.has_edge(u, v):
                # Path is inconsistent with graph; treat as low confidence
                edge_weights.append(1.0)
                continue

            edge_data = self.graph.get_edge_data(u, v, default={}) or {}
            # relationship_type is guaranteed by GraphConstructor
            rel = str(edge_data.get("relationship_type", "UNKNOWN")).upper()
            w = float(self.relationship_weights.get(rel, 4.0))  # default medium-ish
            edge_weights.append(w)

        # Base risk from edge weights:
        # Use max() to reflect "weakest link" privilege escalation,
        # plus a small contribution from average to reward multiple strong edges.
        w_max = float(np.max(edge_weights)) if edge_weights else 0.0
        w_avg = float(np.mean(edge_weights)) if edge_weights else 0.0
        base = (0.7 * w_max) + (0.3 * w_avg)

        # Hop penalty: more hops reduces likelihood but not linearly.
        # penalty factor in [0.4 .. 1.0]
        penalty = 1.0 / (1.0 + (hop_count - 1) * 0.35)
        penalty = _clamp(penalty, 0.4, 1.0)

        score = base * penalty
        return round(_clamp(score, 0.0, 10.0), 2)

    # -----------------------------
    # Optional: Combined risk
    # -----------------------------
    def combined_path_risk(self, path: List[str], reachable_nodes: Iterable[str]) -> float:
        """
        Optional combined score (0..10):
        - Combines path severity and blast radius.
        """
        br = self.calculate_blast_radius(reachable_nodes)
        ps = self.path_severity_score(path)
        combined = (0.55 * ps) + (0.45 * br)
        return round(_clamp(combined, 0.0, 10.0), 2)

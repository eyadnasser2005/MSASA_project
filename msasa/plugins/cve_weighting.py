from __future__ import annotations

from dataclasses import replace
from typing import Dict, Any

import networkx as nx

from msasa.core.models import Finding


class CVEWeightingPlugin:
    """
    Simulated CVE lookup + weighting.

    Rule:
    - If any node in the path has node_type == 'Server' (case-insensitive),
      add +2.0 to finding.risk_score to simulate a high CVSS exposure on that node.

    This plugin needs the graph so it can read node attributes.
    """

    def __init__(self, graph: nx.DiGraph, server_bonus: float = 2.0) -> None:
        self.graph = graph
        self.server_bonus = float(server_bonus)

    def enrich(self, finding: Finding) -> Finding:
        bonus = 0.0

        for node_id in finding.path:
            attrs = self.graph.nodes.get(node_id, {})
            node_type = str(attrs.get("node_type", "")).strip().lower()
            if node_type == "server":
                bonus = self.server_bonus
                break

        if bonus <= 0.0:
            return finding

        new_score = float(finding.risk_score) + bonus
        return replace(finding, risk_score=round(new_score, 2))

from __future__ import annotations

from dataclasses import replace
from typing import Tuple, Set

from msasa.core.models import Finding


class NistMapperPlugin:
    """
    Enriches a Finding with NIST CSF 2.0 control hints.

    Rules:
    - If path length > 1 hop => add PR.AC-01
    - If it reaches a database => add PR.DS-01
    """

    def enrich(self, finding: Finding) -> Finding:
        violations: Set[str] = set(finding.nist_violations)

        # Path length in nodes; >2 nodes implies >1 hop
        if len(finding.path) > 2:
            violations.add("PR.AC-01")

        # "reaches a database" heuristic: any node id contains 'db' or 'database'
        # (kept simple & data-agnostic; you can later use node_type metadata)
        for node_id in finding.path:
            nid = str(node_id).lower()
            if "database" in nid or re.match(r".*\bdb\b.*", nid):
                violations.add("PR.DS-01")
                break

        return replace(finding, nist_violations=tuple(sorted(violations)))


import re

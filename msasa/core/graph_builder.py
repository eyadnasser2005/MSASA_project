from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Set, Tuple

import networkx as nx

from msasa.ingestors.schema import CanonicalRecord


def _norm_relationship(rel: str) -> str:
    """
    Normalize relationship types into a consistent, readable format
    for edge attributes (e.g., "member_of" -> "MEMBER_OF").
    """
    s = (rel or "").strip()
    if not s:
        return "UNKNOWN"
    s = s.replace("-", "_").replace(" ", "_")
    return s.upper()


@dataclass
class GraphConstructor:
    """
    Converts CanonicalRecord(Source, Relationship, Target) rows into a directed graph.

    Nodes: record.source and record.target
    Edges: source -> target, with edge attribute:
      - relationship_type: normalized relationship string (e.g., MEMBER_OF)
    """

    def build_digraph(self, records: Iterable[CanonicalRecord]) -> nx.DiGraph:
        g = nx.DiGraph()

        for rec in records:
            src = (rec.source or "").strip()
            tgt = (rec.target or "").strip()
            rel = _norm_relationship(rec.relationship)

            if not src or not tgt:
                # Skip incomplete rows; ingestors should already clean these,
                # but stay defensive at the core boundary.
                continue

            # Add nodes with basic attributes; keep it minimal and data-agnostic.
            # Types are optional; schema defaults to "unknown".
            if not g.has_node(src):
                g.add_node(
                    src,
                    node_type=rec.source_type,
                    labels=sorted(list(rec.labels)) if rec.labels else [],
                )

            if not g.has_node(tgt):
                g.add_node(
                    tgt,
                    node_type=rec.target_type,
                    labels=sorted(list(rec.labels)) if rec.labels else [],
                )

            # Add / update edge with relationship attribute.
            # If multiple records define the same (src, tgt), we preserve all relationship types.
            if g.has_edge(src, tgt):
                existing = g[src][tgt].get("relationship_types", [])
                if rel not in existing:
                    existing.append(rel)
                g[src][tgt]["relationship_types"] = existing
                # keep a single "relationship_type" field for convenience
                g[src][tgt]["relationship_type"] = existing[0] if existing else rel
            else:
                g.add_edge(
                    src,
                    tgt,
                    relationship_type=rel,
                    relationship_types=[rel],
                )

        return g

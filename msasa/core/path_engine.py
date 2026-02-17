from __future__ import annotations

from dataclasses import dataclass
from typing import List, Set, Iterable, Optional, Dict, Any

import networkx as nx


@dataclass
class PathEngine:
    """
    Core pathfinding engine for MSASA.

    - find_all_attack_paths(): enumerate simple (cycle-free) paths from A -> B
    - get_transitive_closure(): compute every node reachable from a start node
      across any number of hops (cycle-safe)
    """
    graph: nx.DiGraph
    default_max_depth: int = 8  # safety cap for large graphs

    def find_all_attack_paths(
        self,
        start_node: str,
        target_node: str,
        max_depth: Optional[int] = None,
    ) -> List[List[str]]:
        """
        Returns a list of paths (each path is a list of node IDs) from start_node
        to target_node. Uses cycle-safe enumeration (simple paths).

        max_depth bounds the number of hops (edges). If None, uses default_max_depth.
        """
        if start_node not in self.graph or target_node not in self.graph:
            return []

        cutoff = self.default_max_depth if max_depth is None else max_depth
        if cutoff < 1:
            return []

        # networkx.all_simple_paths avoids cycles by definition (simple path)
        # cutoff is in number of edges
        try:
            paths_iter = nx.all_simple_paths(self.graph, start_node, target_node, cutoff=cutoff)
            return [list(p) for p in paths_iter]
        except nx.NetworkXNoPath:
            return []

    def get_transitive_closure(self, start_node: str) -> Set[str]:
        """
        Returns the set of all nodes reachable from start_node via directed edges,
        across any number of hops. Cycle-safe (uses graph traversal).
        """
        if start_node not in self.graph:
            return set()

        # descendants() returns all nodes reachable from start_node in a DiGraph
        # and is safe even when cycles exist.
        reachable = nx.descendants(self.graph, start_node)
        return set(reachable)

    # Optional utility: for visibility/debugging
    def reachable_within_depth(self, start_node: str, max_depth: int) -> Set[str]:
        """
        Returns nodes reachable within <= max_depth hops.
        Useful for large graphs where full closure may be huge.
        """
        if start_node not in self.graph or max_depth < 1:
            return set()

        visited: Set[str] = set()
        frontier: Set[str] = {start_node}

        for _ in range(max_depth):
            next_frontier: Set[str] = set()
            for node in frontier:
                for nbr in self.graph.successors(node):
                    if nbr not in visited and nbr != start_node:
                        visited.add(nbr)
                        next_frontier.add(nbr)
            frontier = next_frontier
            if not frontier:
                break

        return visited

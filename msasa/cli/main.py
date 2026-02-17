from __future__ import annotations

import argparse
from pathlib import Path
from typing import List, Tuple

from msasa.config import DEFAULT_REPORT_MD
from msasa.ingestors.csv_excel import CSVIngestor
from msasa.core.graph_builder import GraphConstructor
from msasa.core.path_engine import PathEngine
from msasa.core.risk_engine import RiskEvaluator
from msasa.core.models import Finding

from msasa.plugins.nist_mapper import NistMapperPlugin
from msasa.plugins.cve_weighting import CVEWeightingPlugin

from msasa.output.report_md import MarkdownReporter


def _vprint(verbose: bool, msg: str) -> None:
    if verbose:
        print(msg)


def build_findings(
    source: str,
    target: str,
    paths: List[List[str]],
    reachable: set[str],
    risk: RiskEvaluator,
) -> List[Finding]:
    findings: List[Finding] = []

    for p in paths:
        # Base risk math (0..10)
        path_score = risk.path_severity_score(p)
        blast = risk.calculate_blast_radius(reachable)

        # Combined score (still 0..10)
        combined = risk.combined_path_risk(p, reachable)

        findings.append(
            Finding(
                path=tuple(p),
                risk_score=combined,
                nist_violations=tuple(),  # plugins will enrich
            )
        )

    # Highest risk first
    findings.sort(key=lambda f: f.risk_score, reverse=True)
    return findings


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="msasa",
        description="MSASA (Multi-Stage Attack Surface Analyzer): transitive attack path analysis mapped to NIST CSF 2.0",
    )

    parser.add_argument(
        "--seed",
        type=str,
        default=str(DEFAULT_REPORT_MD.parent.parent / "examples" / "seeds" / "sample_seed.csv"),
        help="Path to seed CSV/XLSX defining Source, Relationship, Target columns (fuzzy-mapped).",
    )
    parser.add_argument(
        "--source",
        type=str,
        required=True,
        help="The starting identity/user/node to audit (must match a node ID in the seed).",
    )
    parser.add_argument(
        "--target",
        type=str,
        required=True,
        help="The target asset/node to protect (must match a node ID in the seed).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print progress so you can see the engine working in real-time.",
    )
    parser.add_argument(
        "--out",
        type=str,
        default=str(DEFAULT_REPORT_MD),
        help="Output path for the Markdown report.",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=8,
        help="Maximum hops when enumerating attack paths (safety cap).",
    )

    args = parser.parse_args()
    verbose: bool = bool(args.verbose)

    seed_path = Path(args.seed)
    out_path = Path(args.out)
    source = args.source
    target = args.target

    _vprint(verbose, f"[1/5] Ingesting seed data: {seed_path}")
    ingestor = CSVIngestor(str(seed_path))
    records = ingestor.load_records()
    _vprint(verbose, f"      Loaded records: {len(records)}")

    _vprint(verbose, "[2/5] Building directed graph (networkx DiGraph)")
    graph = GraphConstructor().build_digraph(records)
    _vprint(verbose, f"      Nodes: {graph.number_of_nodes()} | Edges: {graph.number_of_edges()}")

    _vprint(verbose, f"[3/5] Running path engine: source='{source}' -> target='{target}'")
    path_engine = PathEngine(graph=graph, default_max_depth=int(args.max_depth))
    paths = path_engine.find_all_attack_paths(source, target, max_depth=int(args.max_depth))
    reachable = path_engine.get_transitive_closure(source)
    _vprint(verbose, f"      Paths found: {len(paths)} | Reachable nodes from source: {len(reachable)}")

    _vprint(verbose, "[4/5] Scoring findings + enriching with plugins (NIST + simulated CVE weighting)")
    risk = RiskEvaluator(graph=graph)

    findings = build_findings(source, target, paths, reachable, risk)

    # Plugins
    nist_plugin = NistMapperPlugin()
    cve_plugin = CVEWeightingPlugin(graph=graph, server_bonus=2.0)

    enriched: List[Finding] = []
    for f in findings:
        f2 = nist_plugin.enrich(f)
        f3 = cve_plugin.enrich(f2)
        enriched.append(f3)

    enriched.sort(key=lambda f: f.risk_score, reverse=True)
    _vprint(verbose, f"      Findings (post-enrichment): {len(enriched)}")

    _vprint(verbose, f"[5/5] Generating Markdown report: {out_path}")
    reporter = MarkdownReporter()
    out_file = reporter.export(enriched, out_path)
    _vprint(verbose, f"      Done. Report saved to: {out_file}")

    # Always print final path (useful even without --verbose)
    print(f"Report: {out_file}")


if __name__ == "__main__":
    main()

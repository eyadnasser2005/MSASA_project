# MSASA : Multi-Stage Attack Surface Analyzer

MSASA is a modular cybersecurity analysis tool that ingests heterogeneous “seed” datasets (identity, access, infrastructure, or application relationships), normalizes them into a consistent graph model, and mathematically evaluates **transitive attack paths** (reachability across multi-hop relationships). The core engine builds a directed graph representing an “identity perimeter,” then computes path-based risk signals (e.g., shortest paths, all simple paths within constraints, cumulative exposure) to produce a **prioritized remediation roadmap**. Findings are mapped to **NIST CSF 2.0** categories-primarily **PR.AC (Identity Management, Authentication, and Access Control)** and **DE.AE (Anomalies and Events)**-so the output is both technically actionable and framework-aligned.

---

## Project Directory Structure

```
msasa/
├── README.md
├── requirements.txt
├── pyproject.toml                 # optional (recommended if using Poetry/PEP 517)
├── msasa/                         # package root
│   ├── __init__.py
│   ├── config.py                  # central config (paths, thresholds, scoring constants)
│   ├── core/                      # graph logic + pathfinding (the "brain")
│   │   ├── __init__.py
│   │   ├── models.py              # OOP domain models (Node, Edge, GraphBuildSpec, Finding)
│   │   ├── graph_builder.py       # builds a networkx DiGraph from normalized records
│   │   ├── path_engine.py         # multi-hop reachability + path algorithms
│   │   └── risk_engine.py         # transitive risk math (blast radius, weights, scoring)
│   ├── ingestors/                 # data normalization (data-agnostic input layer)
│   │   ├── __init__.py
│   │   ├── base.py                # abstract interfaces + contracts
│   │   ├── schema.py              # canonical normalized schema (Source, Relationship, Target)
│   │   └── csv_excel.py           # pandas loader for CSV/XLSX seeds
│   ├── plugins/                   # optional intelligence modules
│   │   ├── __init__.py
│   │   ├── base.py                # plugin interface (enrich findings/nodes/edges)
│   │   ├── nist_mapper.py         # maps findings to NIST CSF 2.0 categories/subcategories
│   │   └── cve_weighting.py       # CVE lookup/weighting hooks (optional enrichment)
│   ├── output/                    # reporting/export
│   │   ├── __init__.py
│   │   ├── reporter_base.py       # exporter interface
│   │   ├── report_md.py           # markdown summary report
│   │   └── report_json.py         # machine-readable export (for SIEM, pipelines)
│   └── cli/
│       ├── __init__.py
│       └── main.py                # command line entrypoint (run analysis end-to-end)
└── examples/
    ├── seeds/
    │   ├── sample_seed.csv        # minimal example seed (Source, Relationship, Target)
    │   └── sample_seed.xlsx
    └── expected_outputs/
        └── sample_report.json
```

---

## Core Design Principles

### 1) OOP-first Architecture

MSASA is built around clear interfaces and domain objects:

* **Ingestor**: loads and normalizes arbitrary source data into a canonical schema.
* **GraphBuilder**: constructs a directed graph (networkx) from normalized records.
* **PathEngine**: computes reachability and transitive paths across relationship chains.
* **RiskEngine**: applies weighting and scoring models (e.g., “blast radius”).
* **Plugins**: enrich nodes/edges/findings (NIST mapping, CVE weighting, etc.).
* **Reporters**: export results in human and machine-readable formats.

### 2) Data-Agnostic Input (Source / Relationship / Target)

All input formats are reduced to a single canonical record type:

* **Source**: the origin entity (user, service account, host, app, role, group)
* **Relationship**: the edge/permission/connection (member_of, can_assume, admin_of, rdp_to)
* **Target**: the destination entity
* (Optional fields): environment, confidence, timestamps, evidence, privileges, severity

As long as a dataset can be expressed as **edges**, MSASA can process it.

### 3) Standard Libraries

* **pandas**: loading and cleaning CSV/XLSX seed data
* **numpy**: scoring math and vectorized calculations
* **networkx**: graph construction and path analysis

---

## What MSASA Computes

MSASA answers questions like:

* “Can identity A reach asset B through a multi-step privilege chain?”
* “What are the shortest privilege paths to a high-value target?”
* “Which intermediate nodes create the largest transitive exposure (‘blast radius’)?”

Typical outputs include:

* **Reachability** (True/False), **path counts**, **shortest paths**, **bounded-depth paths**
* **Risk-ranked findings** based on transitive exposure and edge/node weights
* **Evidence-ready mapping** to NIST CSF 2.0 subcategories (PR.AC, DE.AE, etc.)

---

## NIST CSF 2.0 Mapping

MSASA maps path-based findings to security outcomes such as:

* **PR.AC** - Identity and access control weaknesses enabling lateral movement
* **DE.AE** - High-signal anomalous pathways and suspicious privilege chaining patterns

Mapping is implemented as a plugin to keep the core engine framework-agnostic.

---

## Installation

Create a virtual environment and install dependencies:

```bash
pip install -r requirements.txt
```

Example `requirements.txt`:

```text
pandas
numpy
networkx
```

---

## Quick Usage (Planned CLI)

```bash
python -m msasa.cli.main --seed examples/seeds/sample_seed.csv --out output/
```

Expected flow:

1. Ingest seed data (CSV/XLSX/other)
2. Normalize into canonical Source/Relationship/Target records
3. Build directed graph
4. Compute transitive paths + risk scores
5. Enrich via plugins (NIST mapping, CVE weighting)
6. Export report(s)


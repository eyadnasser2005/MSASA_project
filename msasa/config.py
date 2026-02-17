"""
Central configuration for MSASA.

- Risk thresholds
- Default paths
- NIST CSF 2.0 mapping dictionary (lightweight, extensible)
"""

from __future__ import annotations

from pathlib import Path

# -----------------------------
# Risk thresholds (0..10 scale)
# -----------------------------
RISK_HIGH_THRESHOLD: float = 7.0   # High if > 7
RISK_MED_THRESHOLD: float = 4.0    # Medium if > 4

# Optional: canonical bands (useful for reporting)
RISK_BANDS = {
    "HIGH": RISK_HIGH_THRESHOLD,
    "MED": RISK_MED_THRESHOLD,
    "LOW": 0.0,
}

# -----------------------------
# Default file paths
# -----------------------------
PROJECT_ROOT = Path(__file__).resolve().parents[1]  # .../msasa (package root)
DEFAULT_SEED_DIR = PROJECT_ROOT / "examples" / "seeds"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "output"

DEFAULT_SEED_CSV = DEFAULT_SEED_DIR / "sample_seed.csv"
DEFAULT_SEED_XLSX = DEFAULT_SEED_DIR / "sample_seed.xlsx"

DEFAULT_REPORT_JSON = DEFAULT_OUTPUT_DIR / "msasa_report.json"
DEFAULT_REPORT_MD = DEFAULT_OUTPUT_DIR / "msasa_report.md"

# -----------------------------
# NIST CSF 2.0 mappings
# -----------------------------
# Minimal, practical mapping for identity-perimeter / path findings.
# You can expand this later without changing the core engine.
NIST_CSF_2_0 = {
    # Protect: Identity Management, Authentication, and Access Control
    "PR.AC": {
        "name": "Identity Management, Authentication, and Access Control",
        "description": "Access is managed and protected to reduce the likelihood and impact of unauthorized access.",
    },
    # Detect: Anomalies and Events
    "DE.AE": {
        "name": "Anomalies and Events",
        "description": "Anomalous activity is detected and the potential impact of events is understood.",
    },
    # Optional common add-ons (use if your plugins produce these)
    "ID.AM": {
        "name": "Asset Management",
        "description": "Assets are inventoried and understood to support risk decisions.",
    },
    "ID.RA": {
        "name": "Risk Assessment",
        "description": "Risk is identified, analyzed, and prioritized based on likelihood and impact.",
    },
}

# Relationship → likely NIST category hints (used by nist_mapper plugin)
RELATIONSHIP_TO_NIST_HINTS = {
    "member_of": ["PR.AC"],
    "can_assume": ["PR.AC"],
    "can_impersonate": ["PR.AC"],
    "admin_of": ["PR.AC"],
    "rdp_to": ["PR.AC", "DE.AE"],
    "ssh_to": ["PR.AC", "DE.AE"],
    "token_exchange": ["PR.AC", "DE.AE"],
    "suspicious_chain": ["DE.AE"],
}

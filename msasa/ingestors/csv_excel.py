from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any

import pandas as pd

from msasa.ingestors.base import BaseIngestor
from msasa.ingestors.schema import CanonicalRecord


def _norm_col(name: str) -> str:
    """
    Normalize column names for fuzzy matching:
    - lowercase
    - remove spaces, underscores, hyphens
    """
    s = str(name).strip().lower()
    for ch in (" ", "_", "-"):
        s = s.replace(ch, "")
    return s


# Canonical field -> accepted synonyms (normalized with _norm_col)
_FUZZY_SYNONYMS: Dict[str, Tuple[str, ...]] = {
    "source": (
        "source", "src", "from", "origin", "actor", "principal",
        "user", "username", "account", "employee", "identity",
        "subject", "initiator",
    ),
    "relationship": (
        "relationship", "relation", "rel", "edge", "link", "connection",
        "permission", "privilege", "access", "action", "grant", "can",
        "role", "membership", "type",
    ),
    "target": (
        "target", "tgt", "to", "destination", "dest", "resource",
        "object", "asset", "host", "server", "system", "application",
        "endpoint", "group", "role", "service",
    ),
    # Optional support (if present)
    "source_type": ("sourcetype", "srctype", "actortype", "principaltype", "usertype"),
    "target_type": ("targettype", "tgttype", "resourcetype", "objecttype", "assettype"),
}


@dataclass(frozen=True)
class CSVIngestor(BaseIngestor):
    """
    Reads CSV or XLSX seed data and converts every row to CanonicalRecord.

    Fuzzy mapping:
      If seed columns are named differently (e.g., "Employee" instead of "Source"),
      the ingestor attempts to map them automatically using synonyms.
    """
    filepath: str
    sheet_name: Optional[str] = None  # for xlsx
    user_column_overrides: Optional[Dict[str, str]] = None
    drop_empty_rows: bool = True

    def load_records(self) -> List[CanonicalRecord]:
        path = Path(self.filepath)

        if not path.exists():
            raise FileNotFoundError(f"Seed file not found: {path}")

        df = self._read_file(path)

        if df.empty:
            return []

        # Build mapping from canonical fields -> actual df column names
        col_map = self._resolve_column_mapping(df)

        # Validate required columns
        for required in ("source", "relationship", "target"):
            if required not in col_map:
                present = ", ".join([str(c) for c in df.columns])
                raise ValueError(
                    f"Missing required field '{required}'. "
                    f"Columns present: [{present}]. "
                    f"Tip: rename columns to Source/Relationship/Target or use overrides."
                )

        # Prepare a set of columns that are "consumed" by canonical fields
        consumed_cols = set(col_map.values())

        records: List[CanonicalRecord] = []
        for _, row in df.iterrows():
            source = self._cell_to_str(row.get(col_map["source"]))
            relationship = self._cell_to_str(row.get(col_map["relationship"]))
            target = self._cell_to_str(row.get(col_map["target"]))

            if self.drop_empty_rows and (not source or not relationship or not target):
                continue

            source_type = self._cell_to_str(row.get(col_map.get("source_type"))) if col_map.get("source_type") else "unknown"
            target_type = self._cell_to_str(row.get(col_map.get("target_type"))) if col_map.get("target_type") else "unknown"

            # Everything else is preserved as attributes for plugins/risk logic
            attributes: Dict[str, Any] = {}
            for c in df.columns:
                if c in consumed_cols:
                    continue
                val = row.get(c)
                if pd.isna(val):
                    continue
                attributes[str(c)] = val

            records.append(
                CanonicalRecord(
                    source=source,
                    relationship=relationship,
                    target=target,
                    source_type=source_type or "unknown",
                    target_type=target_type or "unknown",
                    attributes=attributes,
                )
            )

        return records

    def _read_file(self, path: Path) -> pd.DataFrame:
        ext = path.suffix.lower()
        if ext == ".csv":
            return pd.read_csv(path)
        if ext in (".xlsx", ".xls"):
            return pd.read_excel(path, sheet_name=self.sheet_name or 0)
        raise ValueError(f"Unsupported file type: {ext}. Use .csv or .xlsx")

    def _resolve_column_mapping(self, df: pd.DataFrame) -> Dict[str, str]:
        """
        Returns a dict: canonical_field -> actual_df_column_name
        Supports user overrides and fuzzy synonym matching.
        """
        normalized_to_actual: Dict[str, str] = {_norm_col(c): str(c) for c in df.columns}

        # 1) User overrides (highest priority)
        # Example: {"source": "Employee", "relationship": "Permission", "target": "Resource"}
        mapping: Dict[str, str] = {}
        if self.user_column_overrides:
            for canonical_field, actual_col in self.user_column_overrides.items():
                cf = _norm_col(canonical_field)
                # accept canonical_field as "source"/"relationship"/"target" etc.
                # but store under real canonical keys
                for key in ("source", "relationship", "target", "source_type", "target_type"):
                    if _norm_col(key) == cf:
                        if actual_col not in df.columns:
                            raise ValueError(f"Override column not found in file: {actual_col}")
                        mapping[key] = actual_col

        # 2) Fuzzy matching for any canonical fields not provided by override
        for canonical_field, synonyms in _FUZZY_SYNONYMS.items():
            if canonical_field in mapping:
                continue
            for syn in synonyms:
                actual = normalized_to_actual.get(_norm_col(syn))
                if actual:
                    mapping[canonical_field] = actual
                    break

        return mapping

    @staticmethod
    def _cell_to_str(val: Any) -> str:
        if val is None or (isinstance(val, float) and pd.isna(val)) or (isinstance(val, str) and not val.strip()):
            return ""
        return str(val).strip()

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Iterable, Dict, Any, Union

from msasa.core.models import Finding
from msasa.output.reporter_base import ReporterBase


def _finding_to_json(f: Finding) -> Dict[str, Any]:
    return {
        "path": list(f.path),
        "risk_score": float(f.risk_score),
        "nist_violations": list(f.nist_violations),
    }


class JSONReporter(ReporterBase):
    def export(self, findings: Iterable[Finding], out_path: Union[str, Path]) -> Path:
        out = Path(out_path)
        out.parent.mkdir(parents=True, exist_ok=True)

        findings_list = list(findings)
        findings_list.sort(key=lambda f: f.risk_score, reverse=True)

        payload = {
            "tool": "MSASA",
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "finding_count": len(findings_list),
            "findings": [_finding_to_json(f) for f in findings_list],
        }

        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return out

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable, List, Union

from msasa.config import RISK_HIGH_THRESHOLD, RISK_MED_THRESHOLD
from msasa.core.models import Finding
from msasa.output.reporter_base import ReporterBase


def _fmt_path(path: tuple[str, ...]) -> str:
    return " → ".join(path)


def _risk_label(score: float) -> str:
    if score > RISK_HIGH_THRESHOLD:
        return "HIGH"
    if score > RISK_MED_THRESHOLD:
        return "MED"
    return "LOW"


def _risk_cell(score: float) -> str:
    if score > RISK_HIGH_THRESHOLD:
        return f"<b><span style='color:#c1121f'>{score:.2f}</span></b>"
    if score > RISK_MED_THRESHOLD:
        return f"**{score:.2f}**"
    return f"{score:.2f}"


@dataclass(frozen=True)
class MarkdownReporter(ReporterBase):
    title: str = "MSASA Report — Multi-Stage Attack Surface Analysis"

    def generate(self, findings: Iterable[Finding]) -> str:
        findings_list = list(findings)
        findings_list.sort(key=lambda f: f.risk_score, reverse=True)

        generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        lines: List[str] = []
        lines.append(f"# {self.title}")
        lines.append("")
        lines.append(f"Generated: **{generated_at}**")
        lines.append("")
        lines.append("## Executive Summary")
        lines.append(
            "This report summarizes transitive attack-path findings discovered by MSASA. "
            "Findings are ranked by risk score and mapped to NIST CSF 2.0 control hints."
        )
        lines.append("")
        lines.append(f"- Total findings: **{len(findings_list)}**")
        lines.append(f"- High risk threshold: **> {RISK_HIGH_THRESHOLD}**")
        lines.append(f"- Medium risk threshold: **> {RISK_MED_THRESHOLD}**")
        lines.append("")

        lines.append("## Findings (Ranked)")
        lines.append("")
        lines.append("| Rank | Risk | Severity | Path | NIST Signals |")
        lines.append("|---:|---:|:---:|---|---|")

        for idx, f in enumerate(findings_list, start=1):
            path_str = _fmt_path(f.path)
            nist = ", ".join(f.nist_violations) if f.nist_violations else "-"
            lines.append(
                f"| {idx} | {_risk_cell(float(f.risk_score))} | {_risk_label(float(f.risk_score))} | "
                f"`{path_str}` | {nist} |"
            )

        lines.append("")
        lines.append("## Remediation Steps")
        lines.append("")
        lines.append("1. **Containment (High Risk / Privilege Escalation Paths)** — break the highest-risk edges and harden MFA.")
        lines.append("2. **Eradication (Access Cleanup)** — enforce least privilege; remove stale/high-priv delegations.")
        lines.append("3. **Recovery (Validation & Monitoring)** — confirm reachability is removed; add detections for chaining.")
        lines.append("4. **Prevent Recurrence (Governance)** — apply PR.AC controls and DE.AE monitoring baselines.")
        lines.append("")

        return "\n".join(lines)

    def export(self, findings: Iterable[Finding], out_path: Union[str, Path]) -> Path:
        out = Path(out_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(self.generate(findings), encoding="utf-8")
        return out

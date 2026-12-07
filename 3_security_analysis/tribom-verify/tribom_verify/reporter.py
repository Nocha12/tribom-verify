from __future__ import annotations

import json
from typing import Any, Dict

from .models import VerificationReport


def render_json(report: VerificationReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render_markdown(report: VerificationReport) -> str:
    ev = report.evidence_summary
    lines = [
        "# TriBOM-Verify Verification Report",
        "",
        f"- **Artifact**: `{report.artifact_path}`",
        f"- **BOM(s)**: {', '.join(f'`{p}`' for p in report.bom_paths)}",
        f"- **Unpack Status**: `{ev['unpack_status']}` ({ev['files_scanned']} files, {ev['total_bytes']:,} bytes)",
        f"- **Runtime**: {report.runtime_ms:.1f} ms",
        "",
        "## Evidence vs Declared Summary",
        "| Layer | Observed on Device | Declared in BOM | Findings |",
        "|---|---:|---:|---:|",
        f"| SBOM (Software) | {ev['software_observed']} | {ev['software_declared']} | {report.domain_breakdown.get('SBOM', 0)} |",
        f"| CBOM (Crypto) | {ev['crypto_observed']} | {ev['crypto_declared']} | {report.domain_breakdown.get('CBOM', 0)} |",
        f"| AI-BOM (Models) | {ev['ai_models_observed']} | {ev['ai_models_declared']} | {report.domain_breakdown.get('AI-BOM', 0)} |",
        f"| Cross-BOM (X1-X4) | — | — | {report.domain_breakdown.get('CROSS-BOM', 0)} |",
        "",
        "## Epistemic Classification",
        f"- `AUTOMATED_CONFIRMED`: {report.epistemic_breakdown.get('AUTOMATED_CONFIRMED', 0)}",
        f"- `MANUAL_REVIEW_REQUIRED`: {report.epistemic_breakdown.get('MANUAL_REVIEW_REQUIRED', 0)}",
        f"- `UNVERIFIABLE`: {report.epistemic_breakdown.get('UNVERIFIABLE', 0)}",
        "",
        "## Compliance Posture",
        f"- **NTIA SBOM Minimum Elements Score**: {report.compliance.ntia_sbom_score:.0%}",
        f"- **NIST IR 8547 PQC Ready Ratio**: {f'{report.compliance.nist_pqc_ready_ratio:.0%}' if report.compliance.nist_pqc_ready_ratio is not None else 'N/A'}",
        f"- **EU CRA Gaps**: {len(report.compliance.eu_cra_gaps)}",
        f"- **EU AI Act Annex IV Gaps**: {len(report.compliance.eu_ai_act_gaps)}",
        "",
        "## Findings",
    ]
    if not report.findings:
        lines.append("_No discrepancies detected._")
    else:
        lines.append("| Rule | Domain | Severity | Epistemic | Component | Title |")
        lines.append("|---|---|---|---|---|---|")
        for f in report.findings:
            lines.append(
                f"| `{f.rule_id}` | {f.domain.value} | **{f.severity.value}** | `{f.epistemic.value}` | `{f.component}` | {f.title} |"
            )
    return "\n".join(lines) + "\n"


def render_sarif(report: VerificationReport) -> Dict[str, Any]:
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
    results = []
    for f in report.findings:
        loc_uri = f.evidence_paths[0] if f.evidence_paths else report.artifact_path
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level_map.get(f.severity.value, "warning"),
                "message": {"text": f"[{f.epistemic.value}] {f.title}: {f.description}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": loc_uri}}}],
                "properties": {
                    "domain": f.domain.value,
                    "epistemic": f.epistemic.value,
                    "standards": f.standards,
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TriBOM-Verify",
                        "version": "0.1.0",
                        "informationUri": "https://safe-iot.com/",
                    }
                },
                "results": results,
            }
        ],
    }

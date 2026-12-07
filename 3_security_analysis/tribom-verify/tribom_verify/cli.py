from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .reporter import render_json, render_markdown, render_sarif
from .verifier import verify_artifact


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tribom-verify",
        description="TriBOM-Verify: Unified IoT SBOM, CBOM, and AI-BOM verification with Cross-BOM consistency checking.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="Verify an IoT device artifact against one or more BOM files.")
    v.add_argument("--artifact", required=True, help="Path to rootfs directory, tar/zip archive, SquashFS, or firmware binary.")
    v.add_argument("--bom", required=True, action="append", help="Path to CycloneDX 1.5/1.6 or SPDX 2.3/3.0 JSON file (repeatable).")
    v.add_argument("--out-json", help="Write structured JSON report to this path.")
    v.add_argument("--out-md", help="Write Markdown summary report to this path.")
    v.add_argument("--out-sarif", help="Write SARIF 2.1.0 report to this path.")
    v.add_argument("--fail-on-high", action="store_true", help="Exit with code 2 if any CRITICAL or HIGH AUTOMATED_CONFIRMED findings exist.")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "verify":
        report = verify_artifact(args.artifact, args.bom)
        if args.out_json:
            Path(args.out_json).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out_json).write_text(render_json(report), encoding="utf-8")
        if args.out_md:
            Path(args.out_md).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out_md).write_text(render_markdown(report), encoding="utf-8")
        if args.out_sarif:
            Path(args.out_sarif).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out_sarif).write_text(json.dumps(render_sarif(report), indent=2), encoding="utf-8")

        if not (args.out_json or args.out_md or args.out_sarif):
            print(render_markdown(report))
        else:
            print(
                f"TriBOM-Verify complete: {len(report.findings)} findings "
                f"(confirmed={report.epistemic_breakdown.get('AUTOMATED_CONFIRMED', 0)}, "
                f"manual={report.epistemic_breakdown.get('MANUAL_REVIEW_REQUIRED', 0)}, "
                f"unverifiable={report.epistemic_breakdown.get('UNVERIFIABLE', 0)}) "
                f"in {report.runtime_ms:.1f} ms"
            )
        if args.fail_on_high:
            has_hi = any(
                f.severity.value in ("CRITICAL", "HIGH") and f.epistemic.value == "AUTOMATED_CONFIRMED"
                for f in report.findings
            )
            return 2 if has_hi else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())

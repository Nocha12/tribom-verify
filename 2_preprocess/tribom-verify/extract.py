#!/usr/bin/env python3
"""Stage 2 (Preprocess): Unpack IoT artifact and emit normalized Tri-Layer Device Evidence JSON."""
from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "3_security_analysis" / "tribom-verify"))

from tribom_verify.verifier import extract_device_evidence  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="Stage 2: Extract SBOM/CBOM/AI-BOM device evidence")
    ap.add_argument("--artifact", required=True, help="Firmware image, tar/zip archive, or unpacked rootfs dir")
    ap.add_argument("--out", required=True, help="Output JSON path for normalized DeviceEvidence")
    args = ap.parse_args()

    ev = extract_device_evidence(args.artifact)
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(dataclasses.asdict(ev), indent=2, default=str), encoding="utf-8")
    print(
        f"[Stage 2] Extracted evidence: sw={len(ev.software)} crypto={len(ev.crypto_assets)} "
        f"ai_models={len(ev.ai_models)} runtimes={len(ev.ai_runtimes)} status={ev.unpack_status.value}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

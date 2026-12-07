#!/usr/bin/env bash
#
# TriBOM-Verify — SafeIoT Track 2 End-to-End Pipeline Harness
# Runs Stages 1 -> 4 from a clean checkout with zero external Python dependencies.
#
# Usage:
#   ./pipeline_harness/tribom-verify/run.sh
#   ./pipeline_harness/tribom-verify/run.sh --artifact <path> --bom <bom.cdx.json>

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export PYTHONPATH="$REPO_ROOT/3_security_analysis/tribom-verify:${PYTHONPATH:-}"

if [ "$#" -gt 0 ]; then
  echo "==> Running TriBOM-Verify on custom inputs: $*"
  python3 "$REPO_ROOT/3_security_analysis/tribom-verify/verify.py" verify "$@"
  exit 0
fi

# Use repository-relative paths so committed reports never embed machine-specific absolute paths.
cd "$REPO_ROOT"
SAMPLE_DIR="1_analysis_object/tribom-verify/samples/smart-edge-camera"
OUT_DIR="4_analysis_output/tribom-verify/example_run"
mkdir -p "$OUT_DIR"

echo "==> [Stage 1] Checking sample IoT edge-AI device fixture"
if [ ! -d "$SAMPLE_DIR/rootfs" ]; then
  python3 "$REPO_ROOT/1_analysis_object/tribom-verify/build_sample_fixture.py" --out "$SAMPLE_DIR"
fi

echo "==> [Stage 2] Extracting SBOM/CBOM/AI-BOM device evidence"
python3 "$REPO_ROOT/2_preprocess/tribom-verify/extract.py" \
  --artifact "$SAMPLE_DIR/rootfs" \
  --out "$OUT_DIR/device_evidence.json"

echo "==> [Stage 3 & 4] Running 18-rule unified & cross-BOM verification"
python3 "$REPO_ROOT/3_security_analysis/tribom-verify/verify.py" verify \
  --artifact "$SAMPLE_DIR/rootfs" \
  --bom "$SAMPLE_DIR/vendor_bom.cdx.json" \
  --out-json "$OUT_DIR/verification_report.json" \
  --out-md "$OUT_DIR/verification_report.md" \
  --out-sarif "$OUT_DIR/verification_report.sarif"

echo "==> Done! Reports written to $OUT_DIR"

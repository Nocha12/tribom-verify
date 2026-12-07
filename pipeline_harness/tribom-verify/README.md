# Pipeline Harness (`tribom-verify`)

Drop-in executable harness conforming to the SafeIoT Supply-Chain Pipeline (`systemsecurity-uiuc/safeiot-supply-chain-pipeline`) convention.

## Quick Run (Self-Contained Demo)

```bash
./pipeline_harness/tribom-verify/run.sh
```

Builds a deterministic sample firmware + unified CycloneDX 1.6 BOM, runs Stage 2 evidence extraction and Stage 3 verification, and writes `verification_report.json`, `verification_report.md`, and `verification_report.sarif` under `4_analysis_output/tribom-verify/example_run/`.

## Custom Run

All custom arguments are forwarded directly to the Stage 3 `verify.py` CLI:

```bash
./pipeline_harness/tribom-verify/run.sh verify \
  --artifact /path/to/firmware.tar.gz \
  --bom /path/to/declared-bom.cdx.json \
  --out-json 4_analysis_output/tribom-verify/custom_run/report.json \
  --out-md 4_analysis_output/tribom-verify/custom_run/report.md \
  --out-sarif 4_analysis_output/tribom-verify/custom_run/report.sarif.json
```

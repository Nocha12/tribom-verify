# Stage 3: Security Analysis (`tribom-verify`)

Extracts observed firmware evidence from `--artifact` and verifies it against one or more declared BOMs (CycloneDX 1.5/1.6 unified SBOM+CBOM+ML-BOM or SPDX 2.3/3.0 JSON) and runs 18 deterministic verification rules across 4 domains plus explicit epistemic status tracking:

- **SBOM Rules (`S1`–`S5`)**: Missing component (`S1`), phantom component (`S2`), version mismatch (`S3`), SPDX license omission/mismatch (`S4`), known IoT CVE (`S5`).
- **CBOM Rules (`C1`–`C5`)**: Undeclared crypto asset (`C1`), deprecated protocol/cipher/hash (`C2`), weak key size / NIST IR 8547 PQC non-readiness (`C3`), hardcoded private key / expired or self-signed cert (`C4`), contradicted/phantom CBOM claim (`C5`).
- **AI-BOM Rules (`A1`–`A4`)**: Shadow/undeclared edge AI model (`A1`), incomplete AI-BOM metadata (`A2`), model SHA-256/opset mismatch or unverifiable cloud AI (`A3`), unsafe Pickle/PyTorch code-execution opcodes (`A4`).
- **Cross-BOM Rules (`X1`–`X4`)**: SBOM↔CBOM provider/TLS/PQC contradictions (`X1`), SBOM↔AI-BOM runtime/opset contradictions (`X2`), CBOM↔AI-BOM signature/trust-anchor gaps (`X3`), multi-regulation compliance synthesis (`X4`).
- **Epistemic Boundary (`U1`)**: High-entropy/encrypted firmware or missing extractor tool emits explicit `UNVERIFIABLE` rather than false `CLEAN`.

## Usage

```bash
python3 3_security_analysis/tribom-verify/verify.py verify \
  --artifact /path/to/firmware \
  --bom /path/to/bom.cdx.json \
  --out-json /path/to/report.json \
  --out-md /path/to/report.md \
  --out-sarif /path/to/report.sarif.json \
  --fail-on-high
```

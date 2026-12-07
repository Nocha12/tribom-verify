# TriBOM-Verify: Unified SBOM + CBOM + AI-BOM Cross-Verification for IoT Firmware

**SafeIoT Hackathon 2026 — Track 2 (IoT Supply-Chain Security & BOM Verification)**  
License: [MIT](LICENSE) | Zero external Python runtime dependencies (Python 3.9+ standard library)

## Overview

Existing IoT supply-chain scanners (e.g., Syft, Trivy, JBomAudit) either generate SBOMs without verifying them against firmware reality or inspect only a single domain (packages/JARs). Modern edge-AI IoT devices (routers, IP cameras, smart home hubs) ship three tightly coupled supply chains inside the same firmware image:

1. **SBOM (Software)** — `opkg`/`apk`/`dpkg`/ELF shared libraries, licenses, and CVEs
2. **CBOM (Cryptography)** — X.509 certificates, hardcoded private keys, TLS/SSH/MQTT/Wi-Fi daemon configs, ELF crypto symbols, and NIST IR 8547 PQC readiness
3. **AI-BOM (Edge ML Models)** — TFLite, ONNX, GGUF, Safetensors, and PyTorch/Pickle models, unsafe deserialization opcodes, integrity signatures, and provenance metadata

**TriBOM-Verify** extracts ground-truth evidence directly from IoT firmware artifacts (directories, `.tar*`, `.zip`, SquashFS) and cross-verifies it against declared CycloneDX 1.5/1.6 (unified SBOM + CBOM + ML-BOM) and SPDX 2.3/3.0 BOMs using **18 deterministic rules (`S1`–`S5`, `C1`–`C5`, `A1`–`A4`, `X1`–`X4`)** plus **explicit epistemic status separation** (`AUTOMATED_CONFIRMED`, `MANUAL_REVIEW_REQUIRED`, `UNVERIFIABLE`).

## SafeIoT CI/CD 4-Stage Pipeline Layout

Matches `systemsecurity-uiuc/safeiot-supply-chain-pipeline` for direct drop-in integration:

```text
1_analysis_object/tribom-verify/    # Sample fixture builder & public OpenWrt corpus fetcher
2_preprocess/tribom-verify/         # Firmware unpacker + SBOM/CBOM/AI-BOM evidence extractor
3_security_analysis/tribom-verify/  # Core tribom_verify package + verification engine (18 rules)
4_analysis_output/tribom-verify/    # JSON, Markdown, and SARIF 2.1.0 outputs
pipeline_harness/tribom-verify/     # One-command CI/CD harness (run.sh)
benchmarks/                         # TriBOM-Bench (24 ground-truth cases) + real OpenWrt & Syft/Trivy eval
tests/                              # Zero-dependency unittest suite
```

## Quick Start

```bash
# 1. Run the self-contained 4-stage SafeIoT harness (no pip install required)
./pipeline_harness/tribom-verify/run.sh

# 2. Run the unit test suite
PYTHONPATH=3_security_analysis/tribom-verify:tests python3 -m unittest discover -s tests -v

# 3. Verify your own firmware + CycloneDX/SPDX BOM
python3 3_security_analysis/tribom-verify/verify.py verify \
  --artifact /path/to/firmware.tar.gz \
  --bom /path/to/bom.cdx.json \
  --out-json ./out/report.json \
  --out-md ./out/report.md \
  --out-sarif ./out/report.sarif.json
```

## Verification Rule Taxonomy (18 Rules + Epistemic Gate `U1`)

| Domain | Rules | Focus |
|---|---|---|
| **SBOM** | `S1`–`S5` | Missing component (`S1`), phantom component (`S2`), version mismatch (`S3`), SPDX license omission/mismatch (`S4`), known IoT CVE (`S5`) |
| **CBOM** | `C1`–`C5` | Undeclared crypto asset (`C1`), deprecated protocol/cipher/hash (`C2`), weak key size / NIST IR 8547 PQC non-readiness (`C3`), hardcoded private key / expired or self-signed cert (`C4`), contradicted/phantom CBOM claim (`C5`) |
| **AI-BOM** | `A1`–`A4` | Shadow/undeclared edge AI model (`A1`), incomplete AI-BOM metadata (`A2`), model SHA-256/opset mismatch or unverifiable cloud AI (`A3`), unsafe Pickle/PyTorch code-execution opcodes (`A4`) |
| **Cross-BOM** | `X1`–`X4` | SBOM↔CBOM provider/TLS/PQC contradictions (`X1`), SBOM↔AI-BOM runtime/opset contradictions (`X2`), CBOM↔AI-BOM signature/trust-anchor gaps (`X3`), NTIA/NIST IR 8547/EU CRA/EU AI Act compliance synthesis (`X4`) |
| **Epistemic** | `U1` | High-entropy/encrypted firmware or missing extractor emits `UNVERIFIABLE` (never silent zero-finding `CLEAN`) |

## Reproducing Benchmarks

```bash
# Controlled ground-truth TriBOM-Bench (24 cases + 4 ablations)
PYTHONPATH=3_security_analysis/tribom-verify python3 benchmarks/build_tribom_bench.py --out benchmarks/work/tribom-bench
PYTHONPATH=3_security_analysis/tribom-verify python3 benchmarks/eval_benchmark.py \
  --bench-dir benchmarks/work/tribom-bench --out-json benchmarks/work/tribom-bench-results.json

# Real-world OpenWrt (23.05.5 / 22.03.7 / 21.02.7) + SquashFS + Syft/Trivy baseline comparison
PYTHONPATH=3_security_analysis/tribom-verify python3 benchmarks/eval_realworld_and_baselines.py \
  --work-dir benchmarks/work/eval \
  --out-json benchmarks/results/eval.json
```

## Limitations & Explicit Epistemic Boundaries

- **Encrypted / proprietary monolithic firmware**: Cannot be statically inspected without vendor decryption keys; TriBOM-Verify detects high Shannon entropy (> 7.85 bits/byte) and emits `UNVERIFIABLE` (`U1`) rather than claiming a clean bill of health.
- **Offline CVE table (`S3`)**: Ships a curated, verified IoT CVE table for reproducible offline CI/CD runs without API keys; production deployments can layer live OSV/NVD feeds on top of the extracted SBOM evidence.
- **Cloud-only AI endpoints & training datasets (`A4`)**: Static firmware analysis cannot inspect remote cloud inference APIs or proprietary training corpora; such checks are explicitly tagged `MANUAL_REVIEW_REQUIRED`.

## Example Artifacts

- `examples/smart-edge-camera.vendor_bom.cdx.json` — a declared **unified CycloneDX 1.6 BOM** containing SBOM (`library`), CBOM (`cryptographic-asset`), and AI-BOM (`machine-learning-model`) components for the sample edge-AI camera.
- `4_analysis_output/tribom-verify/example_run/` — the extracted device evidence (`device_evidence.json`) and the resulting verification report in JSON, Markdown, and SARIF 2.1.0, produced by `./pipeline_harness/tribom-verify/run.sh`.
- `benchmarks/results/realworld-eval-v3.json` — full results of the 12-image multi-arch firmware corpus, 6 edge-AI models, and the Syft/Trivy baseline comparison. Finding counts in the paper come from v3 (CVE ranges audited against NVD CPE boundaries); `realworld-eval-v1/v2.json` are the earlier runs, kept for transparency (v2 is the source of the reported extraction timings).

## Baselines

`benchmarks/eval_realworld_and_baselines.py` runs **Syft** and **Trivy** on the same artifacts (auto-installed into `benchmarks/work/.tools/bin` from the official install scripts if not on `PATH`) and scores them on the SBOM-only rules they support. `unsquashfs` (squashfs-tools) is needed for binary SquashFS images.

## Extending TriBOM-Verify

| To add... | Where | How |
|---|---|---|
| A new IoT device / firmware | `1_analysis_object/tribom-verify/fetch_public_corpus.sh` or any path | Pass any directory, `.tar*`, `.zip`, or SquashFS image with `--artifact`; add a public URL + SHA-256 to the corpus fetcher for reproducible evaluation. |
| A new BOM format / field | `tribom_verify/bom_parser.py` | Add a `_parse_<format>()` that fills the shared `DeclaredBOM` model and dispatch to it from `parse_bom_bundle()`. |
| A new package manager / crypto library / model format | `tribom_verify/sbom_extractor.py`, `cbom_extractor.py`, `aibom_extractor.py` | Emit `SoftwareEvidence` / `CryptoEvidence` / `AIModelEvidence` records; all rules consume these normalized models. |
| A new verification rule | `tribom_verify/rules.py` | Append a `Finding` (rule ID, severity, epistemic status, evidence paths) inside `run_sbom_rules`, `run_cbom_rules`, `run_aibom_rules`, or `run_cross_bom_rules`. |
| A new CVE | `tribom_verify/cve_db.py` | Add a `CveRecord` to `VERIFIED_IOT_CVES` (affected range, fixed version, optional `precondition` to route to `MANUAL_REVIEW_REQUIRED`). |
| A new test / benchmark case | `tests/`, `benchmarks/build_tribom_bench.py` | Add a `unittest` case, or a ground-truth case (fixture + expected rule IDs) to TriBOM-Bench. |

## Paper & Demo

- Paper (ACM double-column): [`paper/tribom-verify.pdf`](paper/tribom-verify.pdf) (LaTeX source in `paper/`).
- Pitch / demo video: _(link added after upload)_

## Citation

```text
Junseok Yang. TriBOM-Verify: Unified Cross-Layer Verification of IoT SBOM, CBOM, and AI-BOM Claims Against Device Evidence.
SafeIoT Hackathon 2026, Track 2.
```

# TriBOM-Verify Verification Report

- **Artifact**: `1_analysis_object/tribom-verify/samples/smart-edge-camera/rootfs`
- **BOM(s)**: `1_analysis_object/tribom-verify/samples/smart-edge-camera/vendor_bom.cdx.json`
- **Unpack Status**: `AUTOMATED_CONFIRMED` (7 files, 1,916 bytes)
- **Runtime**: 13.3 ms

## Evidence vs Declared Summary
| Layer | Observed on Device | Declared in BOM | Findings |
|---|---:|---:|---:|
| SBOM (Software) | 4 | 3 | 13 |
| CBOM (Crypto) | 3 | 1 | 9 |
| AI-BOM (Models) | 3 | 1 | 5 |
| Cross-BOM (X1-X4) | — | — | 7 |

## Epistemic Classification
- `AUTOMATED_CONFIRMED`: 33
- `MANUAL_REVIEW_REQUIRED`: 1
- `UNVERIFIABLE`: 0

## Compliance Posture
- **NTIA SBOM Minimum Elements Score**: 71%
- **NIST IR 8547 PQC Ready Ratio**: 0%
- **EU CRA Gaps**: 2
- **EU AI Act Annex IV Gaps**: 1

## Findings
| Rule | Domain | Severity | Epistemic | Component | Title |
|---|---|---|---|---|---|
| `S1` | SBOM | **HIGH** | `AUTOMATED_CONFIRMED` | `dnsmasq` | Missing software component in SBOM: dnsmasq |
| `S1` | SBOM | **HIGH** | `AUTOMATED_CONFIRMED` | `mosquitto` | Missing software component in SBOM: mosquitto |
| `S2` | SBOM | **MEDIUM** | `AUTOMATED_CONFIRMED` | `curl` | Phantom software component in SBOM: curl |
| `S4` | SBOM | **MEDIUM** | `AUTOMATED_CONFIRMED` | `busybox` | License mismatch for busybox |
| `S3` | SBOM | **HIGH** | `AUTOMATED_CONFIRMED` | `openssl` | Software version mismatch for openssl |
| `S4` | SBOM | **MEDIUM** | `AUTOMATED_CONFIRMED` | `openssl` | License mismatch for openssl |
| `S5` | SBOM | **HIGH** | `MANUAL_REVIEW_REQUIRED` | `busybox` | Vulnerable component busybox@1.35.0 (CVE-2022-28391) |
| `S5` | SBOM | **CRITICAL** | `AUTOMATED_CONFIRMED` | `dnsmasq` | Vulnerable component dnsmasq@2.78 (CVE-2017-14491) |
| `S5` | SBOM | **HIGH** | `AUTOMATED_CONFIRMED` | `dnsmasq` | Vulnerable component dnsmasq@2.78 (CVE-2020-25681) |
| `S5` | SBOM | **HIGH** | `AUTOMATED_CONFIRMED` | `dnsmasq` | Vulnerable component dnsmasq@2.78 (CVE-2023-28450) |
| `S5` | SBOM | **HIGH** | `AUTOMATED_CONFIRMED` | `mosquitto` | Vulnerable component mosquitto@2.0.15 (CVE-2023-3592) |
| `S5` | SBOM | **HIGH** | `AUTOMATED_CONFIRMED` | `mosquitto` | Vulnerable component mosquitto@2.0.15 (CVE-2023-28366) |
| `S5` | SBOM | **HIGH** | `AUTOMATED_CONFIRMED` | `openssl` | Vulnerable component openssl@1.0.2u (CVE-2022-0778) |
| `C1` | CBOM | **MEDIUM** | `AUTOMATED_CONFIRMED` | `mosquitto.conf:TLSv1.1` | Undeclared cryptographic asset: mosquitto.conf:TLSv1.1 (protocol-config) |
| `C1` | CBOM | **HIGH** | `AUTOMATED_CONFIRMED` | `smart-edge-camera.local` | Undeclared cryptographic asset: smart-edge-camera.local (certificate) |
| `C1` | CBOM | **HIGH** | `AUTOMATED_CONFIRMED` | `camera.key` | Undeclared cryptographic asset: camera.key (private-key) |
| `C2` | CBOM | **HIGH** | `AUTOMATED_CONFIRMED` | `mosquitto.conf:TLSv1.1` | Deprecated cryptographic protocol/cipher in etc/mosquitto/mosquitto.conf |
| `C2` | CBOM | **HIGH** | `AUTOMATED_CONFIRMED` | `smart-edge-camera.local` | Deprecated certificate signature hash (sha1WithRSAEncryption) on smart-edge-camera.local |
| `C3` | CBOM | **CRITICAL** | `AUTOMATED_CONFIRMED` | `smart-edge-camera.local` | Weak RSA key size (1024-bit) in etc/ssl/camera.crt |
| `C4` | CBOM | **MEDIUM** | `AUTOMATED_CONFIRMED` | `smart-edge-camera.local` | Self-signed X.509 certificate: etc/ssl/camera.crt |
| `C4` | CBOM | **CRITICAL** | `AUTOMATED_CONFIRMED` | `camera.key` | Hardcoded private key embedded in firmware: etc/ssl/camera.key |
| `C5` | CBOM | **HIGH** | `AUTOMATED_CONFIRMED` | `TLSv1.3` | Contradicted CBOM protocol claim: TLSv1.3 |
| `A1` | AI-BOM | **HIGH** | `AUTOMATED_CONFIRMED` | `legacy_classifier.pkl` | Shadow / undeclared on-device AI model: legacy_classifier.pkl |
| `A4` | AI-BOM | **CRITICAL** | `AUTOMATED_CONFIRMED` | `legacy_classifier.pkl` | Unsafe code-execution pickle opcodes in AI model legacy_classifier.pkl |
| `A3` | AI-BOM | **CRITICAL** | `AUTOMATED_CONFIRMED` | `person_detect.onnx` | AI model SHA-256 hash mismatch for person_detect.onnx |
| `A1` | AI-BOM | **HIGH** | `AUTOMATED_CONFIRMED` | `wakeword_shadow.tflite` | Shadow / undeclared on-device AI model: wakeword_shadow.tflite |
| `A2` | AI-BOM | **MEDIUM** | `AUTOMATED_CONFIRMED` | `person_detect.onnx` | Incomplete AI-BOM metadata for person_detect.onnx |
| `X1` | CROSS-BOM | **CRITICAL** | `AUTOMATED_CONFIRMED` | `TLSv1.3 <-> openssl` | SBOM<->CBOM contradiction: TLSv1.3 impossible with openssl@1.0.2u |
| `X2` | CROSS-BOM | **HIGH** | `AUTOMATED_CONFIRMED` | `legacy_classifier.pkl` | SBOM<->AI-BOM gap: model 'legacy_classifier.pkl' (pytorch-pickle) lacks runtime in SBOM |
| `X2` | CROSS-BOM | **HIGH** | `AUTOMATED_CONFIRMED` | `person_detect.onnx` | SBOM<->AI-BOM gap: model 'person_detect.onnx' (onnx) lacks runtime in SBOM |
| `X2` | CROSS-BOM | **HIGH** | `AUTOMATED_CONFIRMED` | `wakeword_shadow.tflite` | SBOM<->AI-BOM gap: model 'wakeword_shadow.tflite' (tflite) lacks runtime in SBOM |
| `X3` | CROSS-BOM | **HIGH** | `AUTOMATED_CONFIRMED` | `person_detect.onnx` | CBOM<->AI-BOM trust gap: 'person_detect.onnx' claims signed deployment without signature artifact |
| `X3` | CROSS-BOM | **HIGH** | `AUTOMATED_CONFIRMED` | `person_detect.onnx` | CBOM<->AI-BOM trust gap: 'person_detect.onnx' lacks CBOM signing key/certificate reference |
| `X4` | CROSS-BOM | **MEDIUM** | `AUTOMATED_CONFIRMED` | `compliance-posture` | Multi-regulation BOM compliance gaps detected (NTIA / NIST IR 8547 / EU CRA / EU AI Act) |

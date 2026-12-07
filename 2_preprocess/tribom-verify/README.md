# Stage 2: Preprocess (`tribom-verify`)

Extracts observed ground-truth evidence across all three IoT supply-chain domains from an unpacked or archived firmware artifact into a single deterministic `evidence.json` document:

1. **Observed SBOM Evidence**: `opkg`, `apk`, `dpkg`, `pip`, `npm` metadata + ELF shared library sonames, `DT_NEEDED` hints, version banners, license files, and AI runtime binaries (`libtensorflowlite*`, `libonnxruntime*`, `libggml*`, `libllama*`).
2. **Observed CBOM Evidence**: X.509 certificates (via `openssl x509`), hardcoded private keys, TLS/SSH/MQTT/Wi-Fi daemon configs (`mosquitto.conf`, `sshd_config`, `nginx.conf`, `uhttpd`, `hostapd.conf`, `wpa_supplicant.conf`), ELF cryptographic library symbols, and NIST IR 8547 PQC readiness classification.
3. **Observed AI-BOM Evidence**: Pure-Python binary parsers for TFLite (`TFL3`), ONNX protobuf wire format (IR version, opset, producer), GGUF v2/v3 metadata headers, Safetensors JSON headers, Pickle/PyTorch `.pt` unsafe opcode inspection (`os.system`, `subprocess`, `eval`, `exec`, `__reduce__`), and sibling integrity/signature files (`.sig`, `.asc`, `.sha256`).

## Usage

```bash
python3 2_preprocess/tribom-verify/extract.py \
  --artifact /path/to/firmware_or_rootfs \
  --out /path/to/evidence.json
```

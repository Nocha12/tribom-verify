#!/usr/bin/env python3
"""Generate a lightweight, reproducible IoT Edge-AI Camera sample fixture for Stage 1."""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
from pathlib import Path


def _build_minimal_onnx(opset: int = 18, producer: str = "pytorch", ir_version: int = 9) -> bytes:
    def varint(n: int) -> bytes:
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            if n:
                out.append(b | 0x80)
            else:
                out.append(b)
                break
        return bytes(out)

    def ld(field_num: int, payload: bytes) -> bytes:
        return varint((field_num << 3) | 2) + varint(len(payload)) + payload

    def vi(field_num: int, val: int) -> bytes:
        return varint((field_num << 3) | 0) + varint(val)

    opset_msg = ld(1, b"") + vi(2, opset)
    return vi(1, ir_version) + ld(2, producer.encode()) + ld(3, b"2.3.0") + ld(8, opset_msg)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    base = Path(args.out)
    root = base / "rootfs"
    (root / "usr/lib/opkg").mkdir(parents=True, exist_ok=True)
    (root / "usr/lib/opkg/status").write_text(
        "Package: libopenssl1.0\nVersion: 1.0.2u-1\nLicense: OpenSSL\n\n"
        "Package: busybox\nVersion: 1.35.0-4\nLicense: GPL-2.0-only\n\n"
        "Package: dnsmasq\nVersion: 2.78-1\nLicense: GPL-2.0-only\n\n"
        "Package: mosquitto-ssl\nVersion: 2.0.15-1\nLicense: EPL-2.0\n\n",
        encoding="utf-8",
    )
    (root / "etc/mosquitto").mkdir(parents=True, exist_ok=True)
    (root / "etc/mosquitto/mosquitto.conf").write_text(
        "listener 8883\ntls_version tlsv1.1\n", encoding="utf-8"
    )
    (root / "etc/ssl").mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:1024", "-nodes", "-sha1",
            "-keyout", str(root / "etc/ssl/camera.key"),
            "-out", str(root / "etc/ssl/camera.crt"),
            "-days", "30", "-subj", "/CN=smart-edge-camera.local",
        ],
        check=True,
        capture_output=True,
    )
    (root / "opt/models").mkdir(parents=True, exist_ok=True)
    onnx_bytes = _build_minimal_onnx(opset=18)
    (root / "opt/models/person_detect.onnx").write_bytes(onnx_bytes)
    (root / "opt/models/wakeword_shadow.tflite").write_bytes(b"\x1c\x00\x00\x00TFL3\x00\x00\x00\x00CONV_2D\x00")
    (root / "opt/models/legacy_classifier.pkl").write_bytes(
        b"\x80\x02cposix\nsystem\nq\x00X\x02\x00\x00\x00idq\x01\x85q\x02Rq\x03."
    )

    vendor_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "timestamp": "2026-12-07T00:00:00Z",
            "tools": [{"name": "vendor-release-builder", "version": "1.0"}],
            "component": {"name": "smart-edge-camera-x1", "version": "2.4.1", "type": "device"},
        },
        "components": [
            {
                "bom-ref": "sw-openssl",
                "type": "library",
                "name": "openssl",
                "version": "3.0.15",
                "purl": "pkg:opkg/libopenssl3@3.0.15-1",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
            {
                "bom-ref": "sw-busybox",
                "type": "library",
                "name": "busybox",
                "version": "1.35.0",
                "licenses": [{"license": {"id": "MIT"}}],
            },
            {
                "bom-ref": "sw-curl",
                "type": "library",
                "name": "curl",
                "version": "8.7.1",
                "licenses": [{"license": {"id": "MIT"}}],
            },
            {
                "bom-ref": "cbom-tls13",
                "type": "cryptographic-asset",
                "name": "TLSv1.3",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {"type": "tls", "version": "1.3"},
                },
                "properties": [{"name": "tribom:provider", "value": "sw-openssl"}],
            },
            {
                "bom-ref": "ai-person",
                "type": "machine-learning-model",
                "name": "person_detect.onnx",
                "version": "1.0.0",
                "hashes": [{"alg": "SHA-256", "content": "0" * 64}],
                "properties": [
                    {"name": "tribom:format", "value": "onnx"},
                    {"name": "tribom:opset", "value": "18"},
                    {"name": "tribom:signed", "value": "true"},
                ],
            },
        ],
        "dependencies": [
            {"ref": "cbom-tls13", "dependsOn": ["sw-openssl"]},
        ],
    }
    (base / "vendor_bom.cdx.json").write_text(json.dumps(vendor_bom, indent=2), encoding="utf-8")
    print(f"Sample fixture created at {base}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

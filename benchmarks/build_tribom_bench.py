#!/usr/bin/env python3
"""Build TriBOM-Bench: 24 controlled ground-truth IoT SBOM/CBOM/AI-BOM benchmark cases."""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any, Dict, List


def _build_onnx(opset: int = 18, producer: str = "pytorch", ir_version: int = 9) -> bytes:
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

    def ld(fn: int, p: bytes) -> bytes:
        return varint((fn << 3) | 2) + varint(len(p)) + p

    def vi(fn: int, v: int) -> bytes:
        return varint((fn << 3) | 0) + varint(v)

    return vi(1, ir_version) + ld(2, producer.encode()) + ld(3, b"2.3.0") + ld(8, ld(1, b"") + vi(2, opset))


def _build_gguf(arch: str = "llama", name: str = "edge-kws", lic: str = "apache-2.0") -> bytes:
    def gstr(s: str) -> bytes:
        b = s.encode("utf-8")
        return struct.pack("<Q", len(b)) + b

    kvs = [("general.architecture", arch), ("general.name", name), ("general.license", lic)]
    buf = bytearray(b"GGUF")
    buf.extend(struct.pack("<IQQ", 3, 0, len(kvs)))
    for k, v in kvs:
        buf.extend(gstr(k))
        buf.extend(struct.pack("<I", 8))
        buf.extend(gstr(v))
    return bytes(buf)


def _gen_ca_cert(ca_dir: Path, out_crt: Path, cn: str, bits: int = 2048, sig: str = "sha256", days: int = 365) -> None:
    ca_dir.mkdir(parents=True, exist_ok=True)
    if not (ca_dir / "ca.crt").exists():
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
             "-keyout", str(ca_dir / "ca.key"), "-out", str(ca_dir / "ca.crt"),
             "-days", "3650", "-subj", "/CN=TriBOM-Bench-CA"],
            check=True, capture_output=True,
        )
    csr = ca_dir / f"{cn}.csr"
    key = ca_dir / f"{cn}.key"
    subprocess.run(
        ["openssl", "req", "-newkey", f"rsa:{bits}", "-nodes",
         "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={cn}"],
        check=True, capture_output=True,
    )
    out_crt.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["openssl", "x509", "-req", "-in", str(csr),
         "-CA", str(ca_dir / "ca.crt"), "-CAkey", str(ca_dir / "ca.key"),
         "-CAcreateserial", "-out", str(out_crt), "-days", str(days), f"-{sig}"],
        check=True, capture_output=True,
    )


def _gen_self_signed(out_key: Path, out_crt: Path, cn: str, bits: int = 1024, sig: str = "sha1") -> None:
    out_crt.parent.mkdir(parents=True, exist_ok=True)
    out_key.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", f"rsa:{bits}", "-nodes", f"-{sig}",
         "-keyout", str(out_key), "-out", str(out_crt),
         "-days", "30", "-subj", f"/CN={cn}"],
        check=True, capture_output=True,
    )


def _base_bom(name: str, components: List[Dict[str, Any]], deps: List[Dict[str, Any]] | None = None,
              include_meta: bool = True) -> Dict[str, Any]:
    doc: Dict[str, Any] = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components}
    if include_meta:
        doc["metadata"] = {
            "timestamp": "2026-12-07T00:00:00Z",
            "tools": [{"name": "tribom-bench-gen", "version": "1.0"}],
            "component": {"name": name, "version": "1.0.0", "type": "device"},
        }
    if deps:
        doc["dependencies"] = deps
    return doc


def _sw(ref: str, name: str, version: str, lic: str | None = "MIT", purl: str | None = None, supplier: str | None = "Vendor") -> Dict[str, Any]:
    c: Dict[str, Any] = {"bom-ref": ref, "type": "library", "name": name, "version": version}
    if purl:
        c["purl"] = purl
    if supplier:
        c["supplier"] = {"name": supplier}
    if lic:
        c["licenses"] = [{"license": {"id": lic}}]
    return c


def _write_case(base: Path, case_id: str, category: str, bom_docs: Dict[str, Dict[str, Any]],
                expected_rules: List[str], expected_epistemic: List[str] | None = None,
                artifact_rel: str = "rootfs") -> Path:
    cdir = base / case_id
    cdir.mkdir(parents=True, exist_ok=True)
    bom_files = []
    for fname, doc in bom_docs.items():
        bp = cdir / fname
        bp.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        bom_files.append(fname)
    gt = {
        "case_id": case_id,
        "category": category,
        "artifact": artifact_rel,
        "boms": bom_files,
        "expected_rules": sorted(set(expected_rules)),
        "expected_epistemic": sorted(set(expected_epistemic or ["AUTOMATED_CONFIRMED"])),
    }
    (cdir / "ground_truth.json").write_text(json.dumps(gt, indent=2), encoding="utf-8")
    return cdir


def build_all(out_dir: Path) -> List[str]:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    ca_dir = out_dir / "_ca"
    cases: List[str] = []

    # 1. clean_01_openwrt_router
    c = out_dir / "clean_01_openwrt_router"
    r = c / "rootfs"
    (r / "usr/lib/opkg").mkdir(parents=True)
    (r / "usr/lib/opkg/status").write_text(
        "Package: libopenssl3\nVersion: 3.3.2-1\nLicense: Apache-2.0\n\n"
        "Package: busybox\nVersion: 1.36.1-1\nLicense: GPL-2.0-only\n\n"
    )
    (r / "etc/mosquitto").mkdir(parents=True)
    (r / "etc/mosquitto/mosquitto.conf").write_text("listener 8883\ntls_version tlsv1.3\n")
    _gen_ca_cert(ca_dir, r / "etc/ssl/router.crt", "router.safeiot.local")
    bom = _base_bom("clean-router", [
        _sw("sw-openssl", "openssl", "3.3.2", "Apache-2.0", "pkg:opkg/libopenssl3@3.3.2-1"),
        _sw("sw-busybox", "busybox", "1.36.1", "GPL-2.0-only", "pkg:opkg/busybox@1.36.1-1"),
        {"bom-ref": "c-tls13", "type": "cryptographic-asset", "name": "TLSv1.3",
         "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.3"}},
         "properties": [{"name": "tribom:provider", "value": "sw-openssl"}]},
        {"bom-ref": "c-cert", "type": "cryptographic-asset", "name": "router.safeiot.local",
         "cryptoProperties": {"assetType": "certificate", "algorithmProperties": {"algorithm": "RSA", "parameterSetIdentifier": "2048"}}},
    ], [{"ref": "c-tls13", "dependsOn": ["sw-openssl"]}])
    _write_case(out_dir, "clean_01_openwrt_router", "clean", {"bom.cdx.json": bom}, expected_rules=[])
    cases.append("clean_01_openwrt_router")

    # 2. clean_02_edge_onnx_cam
    c = out_dir / "clean_02_edge_onnx_cam"
    r = c / "rootfs"
    (r / "usr/lib/opkg").mkdir(parents=True)
    (r / "usr/lib/opkg/status").write_text("Package: libopenssl3\nVersion: 3.3.2-1\nLicense: Apache-2.0\n\n")
    (r / "usr/lib/python3.11/site-packages/onnxruntime-1.18.1.dist-info").mkdir(parents=True)
    (r / "usr/lib/python3.11/site-packages/onnxruntime-1.18.1.dist-info/METADATA").write_text(
        "Name: onnxruntime\nVersion: 1.18.1\nLicense: MIT\n"
    )
    _gen_ca_cert(ca_dir, r / "etc/ssl/cam.crt", "cam.safeiot.local")
    (r / "opt/models").mkdir(parents=True)
    ob = _build_onnx(opset=18)
    (r / "opt/models/det.onnx").write_bytes(ob)
    (r / "opt/models/det.onnx.sig").write_bytes(b"SIG")
    bom = _base_bom("clean-onnx-cam", [
        _sw("sw-openssl", "openssl", "3.3.2", "Apache-2.0", "pkg:opkg/libopenssl3@3.3.2-1"),
        _sw("sw-ort", "onnxruntime", "1.18.1", "MIT", "pkg:pypi/onnxruntime@1.18.1"),
        {"bom-ref": "c-cert", "type": "cryptographic-asset", "name": "cam.safeiot.local",
         "cryptoProperties": {"assetType": "certificate", "algorithmProperties": {"algorithm": "RSA", "parameterSetIdentifier": "2048"}}},
        {"bom-ref": "ai-det", "type": "machine-learning-model", "name": "det.onnx", "version": "1.0",
         "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(ob).hexdigest()}],
         "licenses": [{"license": {"id": "Apache-2.0"}}],
         "modelCard": {"modelParameters": {"architectureFamily": "YOLOv8n", "datasets": [{"ref": "coco-2017"}]}},
         "properties": [{"name": "tribom:format", "value": "onnx"}, {"name": "tribom:opset", "value": "18"}, {"name": "tribom:signed", "value": "true"}]},
    ], [{"ref": "ai-det", "dependsOn": ["sw-ort", "c-cert"]}])
    _write_case(out_dir, "clean_02_edge_onnx_cam", "clean", {"bom.cdx.json": bom}, expected_rules=[])
    cases.append("clean_02_edge_onnx_cam")

    # 3. clean_03_edge_tflite_spdx (multi-BOM: SPDX SBOM + CycloneDX CBOM/ML-BOM)
    c = out_dir / "clean_03_edge_tflite_spdx"
    r = c / "rootfs"
    (r / "lib/apk/db").mkdir(parents=True)
    (r / "lib/apk/db/installed").write_text("P:mosquitto\nV:2.0.18-r0\nL:EPL-2.0\n\n")
    (r / "usr/lib/python3.11/site-packages/tflite_runtime-2.14.0.dist-info").mkdir(parents=True)
    (r / "usr/lib/python3.11/site-packages/tflite_runtime-2.14.0.dist-info/METADATA").write_text(
        "Name: tflite-runtime\nVersion: 2.14.0\nLicense: Apache-2.0\n"
    )
    (r / "opt/models").mkdir(parents=True)
    tb = b"\x1c\x00\x00\x00TFL3\x00\x00\x00\x00CONV_2D\x00"
    (r / "opt/models/kws.tflite").write_bytes(tb)
    spdx = {
        "spdxVersion": "SPDX-2.3",
        "creationInfo": {"created": "2026-12-07T00:00:00Z", "creators": ["Tool: tribom-bench"]},
        "packages": [
            {"SPDXID": "SPDXRef-mosq", "name": "mosquitto", "versionInfo": "2.0.18", "licenseConcluded": "EPL-2.0",
             "supplier": "Organization: Eclipse", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:apk/alpine/mosquitto@2.0.18"}]},
            {"SPDXID": "SPDXRef-tfl", "name": "tflite-runtime", "versionInfo": "2.14.0", "licenseConcluded": "Apache-2.0",
             "supplier": "Organization: Google", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/tflite-runtime@2.14.0"}]},
        ],
    }
    cdx = _base_bom("clean-tflite-ml", [
        {"bom-ref": "ai-kws", "type": "machine-learning-model", "name": "kws.tflite", "version": "1.0",
         "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(tb).hexdigest()}],
         "licenses": [{"license": {"id": "Apache-2.0"}}],
         "modelCard": {"modelParameters": {"architectureFamily": "DS-CNN", "datasets": [{"ref": "speech-commands-v2"}]}},
         "properties": [{"name": "tribom:format", "value": "tflite"}]},
    ], [{"ref": "ai-kws", "dependsOn": ["SPDXRef-tfl"]}])
    _write_case(out_dir, "clean_03_edge_tflite_spdx", "clean", {"sbom.spdx.json": spdx, "aibom.cdx.json": cdx}, expected_rules=[])
    cases.append("clean_03_edge_tflite_spdx")

    # 4. clean_04_gguf_pqc_ready
    c = out_dir / "clean_04_gguf_pqc_ready"
    r = c / "rootfs"
    (r / "usr/lib/opkg").mkdir(parents=True)
    (r / "usr/lib/opkg/status").write_text(
        "Package: libopenssl3\nVersion: 3.5.0-1\nLicense: Apache-2.0\n\n"
        "Package: libllama\nVersion: 0.3.2-1\nLicense: MIT\n\n"
    )
    (r / "usr/bin").mkdir(parents=True)
    (r / "usr/bin/pqc_agent").write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 32 + b"OQS_KEM_ml_kem_768\x00")
    (r / "opt/models").mkdir(parents=True)
    gb = _build_gguf("llama", "edge-assistant", "apache-2.0")
    (r / "opt/models/edge.gguf").write_bytes(gb)
    bom = _base_bom("clean-pqc-llm", [
        _sw("sw-openssl", "openssl", "3.5.0", "Apache-2.0", "pkg:opkg/libopenssl3@3.5.0-1"),
        _sw("sw-llama", "llama.cpp", "0.3.2", "MIT", "pkg:opkg/libllama@0.3.2-1"),
        {"bom-ref": "c-pqc", "type": "cryptographic-asset", "name": "ML-KEM/PQC",
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"algorithm": "ML-KEM/PQC", "nistQuantumSecurityLevel": 3}},
         "properties": [{"name": "tribom:provider", "value": "sw-openssl"}, {"name": "tribom:pqc_ready", "value": "true"}]},
        {"bom-ref": "ai-edge", "type": "machine-learning-model", "name": "edge.gguf", "version": "1.0",
         "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(gb).hexdigest()}],
         "licenses": [{"license": {"id": "Apache-2.0"}}],
         "modelCard": {"modelParameters": {"architectureFamily": "llama", "datasets": [{"ref": "open-instruct"}]}},
         "properties": [{"name": "tribom:format", "value": "gguf"}]},
    ], [{"ref": "c-pqc", "dependsOn": ["sw-openssl"]}, {"ref": "ai-edge", "dependsOn": ["sw-llama"]}])
    _write_case(out_dir, "clean_04_gguf_pqc_ready", "clean", {"bom.cdx.json": bom}, expected_rules=[])
    cases.append("clean_04_gguf_pqc_ready")

    # 5. sbom_s1_missing_pkg (including stripped ELF banner)
    c = out_dir / "sbom_s1_missing_pkg"
    r = c / "rootfs"
    (r / "usr/lib/opkg").mkdir(parents=True)
    (r / "usr/lib/opkg/status").write_text(
        "Package: busybox\nVersion: 1.36.1-1\nLicense: GPL-2.0-only\n\n"
        "Package: dnsmasq\nVersion: 2.90-1\nLicense: GPL-2.0-only\n\n"
    )
    (r / "usr/sbin").mkdir(parents=True)
    (r / "usr/sbin/dropbear").write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 32 + b"Dropbear v2024.85\x00")
    bom = _base_bom("s1-missing", [_sw("sw-bb", "busybox", "1.36.1", "GPL-2.0-only", "pkg:opkg/busybox@1.36.1-1")])
    _write_case(out_dir, "sbom_s1_missing_pkg", "sbom", {"bom.cdx.json": bom}, expected_rules=["S1"])
    cases.append("sbom_s1_missing_pkg")

    # 6. sbom_s2_phantom_pkg
    c = out_dir / "sbom_s2_phantom_pkg"
    r = c / "rootfs"
    (r / "usr/lib/opkg").mkdir(parents=True)
    (r / "usr/lib/opkg/status").write_text("Package: busybox\nVersion: 1.36.1-1\nLicense: GPL-2.0-only\n\n")
    bom = _base_bom("s2-phantom", [
        _sw("sw-bb", "busybox", "1.36.1", "GPL-2.0-only", "pkg:opkg/busybox@1.36.1-1"),
        _sw("sw-curl", "curl", "8.7.1", "MIT", "pkg:opkg/curl@8.7.1"),
    ], [{"ref": "sw-bb", "dependsOn": ["sw-curl"]}])
    _write_case(out_dir, "sbom_s2_phantom_pkg", "sbom", {"bom.cdx.json": bom}, expected_rules=["S2"])
    cases.append("sbom_s2_phantom_pkg")

    # 7. sbom_s3_version_spoof
    c = out_dir / "sbom_s3_version_spoof"
    r = c / "rootfs"
    (r / "usr/lib/opkg").mkdir(parents=True)
    (r / "usr/lib/opkg/status").write_text("Package: busybox\nVersion: 1.35.0-1\nLicense: GPL-2.0-only\n\n")
    bom = _base_bom("s3-version", [_sw("sw-bb", "busybox", "1.36.1", "GPL-2.0-only", "pkg:opkg/busybox@1.36.1-1")])
    _write_case(out_dir, "sbom_s3_version_spoof", "sbom", {"bom.cdx.json": bom}, expected_rules=["S3", "S5"])
    cases.append("sbom_s3_version_spoof")

    # 8. sbom_s4_license_conflict
    c = out_dir / "sbom_s4_license_conflict"
    r = c / "rootfs"
    (r / "usr/lib/opkg").mkdir(parents=True)
    (r / "usr/lib/opkg/status").write_text(
        "Package: busybox\nVersion: 1.36.1-1\nLicense: GPL-2.0-only\n\n"
        "Package: mosquitto\nVersion: 2.0.18-1\nLicense: EPL-2.0\n\n"
    )
    bom = _base_bom("s4-license", [
        _sw("sw-bb", "busybox", "1.36.1", "MIT", "pkg:opkg/busybox@1.36.1-1"),
        _sw("sw-mosq", "mosquitto", "2.0.18", None, "pkg:opkg/mosquitto@2.0.18-1"),
    ], [{"ref": "sw-mosq", "dependsOn": ["sw-bb"]}])
    _write_case(out_dir, "sbom_s4_license_conflict", "sbom", {"bom.cdx.json": bom}, expected_rules=["S4"])
    cases.append("sbom_s4_license_conflict")

    # 9. sbom_s5_multi_cve
    c = out_dir / "sbom_s5_multi_cve"
    r = c / "rootfs"
    (r / "usr/lib/opkg").mkdir(parents=True)
    (r / "usr/lib/opkg/status").write_text(
        "Package: dnsmasq\nVersion: 2.77-1\nLicense: GPL-2.0-only\n\n"
        "Package: zlib\nVersion: 1.2.12-1\nLicense: Zlib\n\n"
    )
    bom = _base_bom("s5-cves", [
        _sw("sw-dns", "dnsmasq", "2.77", "GPL-2.0-only", "pkg:opkg/dnsmasq@2.77-1"),
        _sw("sw-z", "zlib", "1.2.12", "Zlib", "pkg:opkg/zlib@1.2.12-1"),
    ], [{"ref": "sw-dns", "dependsOn": ["sw-z"]}])
    _write_case(out_dir, "sbom_s5_multi_cve", "sbom", {"bom.cdx.json": bom}, expected_rules=["S5"])
    cases.append("sbom_s5_multi_cve")

    # 10. cbom_c1_undeclared_crypto
    c = out_dir / "cbom_c1_undeclared_crypto"
    r = c / "rootfs"
    (r / "usr/lib/opkg").mkdir(parents=True)
    (r / "usr/lib/opkg/status").write_text("Package: busybox\nVersion: 1.36.1-1\nLicense: GPL-2.0-only\n\n")
    _gen_ca_cert(ca_dir, r / "etc/ssl/hidden.crt", "hidden.safeiot.local")
    (r / "etc/mosquitto").mkdir(parents=True)
    (r / "etc/mosquitto/mosquitto.conf").write_text("listener 8883\ntls_version tlsv1.3\n")
    bom = _base_bom("c1-undeclared", [_sw("sw-bb", "busybox", "1.36.1", "GPL-2.0-only", "pkg:opkg/busybox@1.36.1-1")])
    _write_case(out_dir, "cbom_c1_undeclared_crypto", "cbom", {"bom.cdx.json": bom}, expected_rules=["C1"])
    cases.append("cbom_c1_undeclared_crypto")

    # 11. cbom_c2_deprecated_tls_ssh
    c = out_dir / "cbom_c2_deprecated_tls_ssh"
    r = c / "rootfs"
    (r / "etc/mosquitto").mkdir(parents=True)
    (r / "etc/mosquitto/mosquitto.conf").write_text("listener 8883\ntls_version tlsv1.1\n")
    (r / "etc/ssh").mkdir(parents=True)
    (r / "etc/ssh/sshd_config").write_text("Ciphers 3des-cbc\nMACs hmac-md5\n")
    (r / "usr/bin").mkdir(parents=True)
    (r / "usr/bin/agent").write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 32 + b"MD5_Init\x00RC4_set_key\x00")
    bom = _base_bom("c2-deprecated", [
        {"bom-ref": "c-tls11", "type": "cryptographic-asset", "name": "TLSv1.1",
         "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.1"}}},
        {"bom-ref": "c-md5", "type": "cryptographic-asset", "name": "MD5",
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"algorithm": "MD5"}}},
        {"bom-ref": "c-rc4", "type": "cryptographic-asset", "name": "RC4",
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"algorithm": "RC4"}}},
        {"bom-ref": "c-ssh", "type": "cryptographic-asset", "name": "sshd_config:weak-ciphers",
         "cryptoProperties": {"assetType": "protocol"}},
    ])
    _write_case(out_dir, "cbom_c2_deprecated_tls_ssh", "cbom", {"bom.cdx.json": bom}, expected_rules=["C2", "X4"])
    cases.append("cbom_c2_deprecated_tls_ssh")

    # 12. cbom_c3_weak_rsa1024
    c = out_dir / "cbom_c3_weak_rsa1024"
    r = c / "rootfs"
    (r / "usr/lib/opkg").mkdir(parents=True)
    (r / "usr/lib/opkg/status").write_text("Package: busybox\nVersion: 1.36.1-1\nLicense: GPL-2.0-only\n\n")
    _gen_ca_cert(ca_dir, r / "etc/ssl/weak.crt", "weak.safeiot.local", bits=1024, sig="sha256")
    bom = _base_bom("c3-weak-key", [
        _sw("sw-bb", "busybox", "1.36.1", "GPL-2.0-only", "pkg:opkg/busybox@1.36.1-1"),
        {"bom-ref": "c-weak", "type": "cryptographic-asset", "name": "weak.safeiot.local",
         "cryptoProperties": {"assetType": "certificate", "algorithmProperties": {"algorithm": "RSA", "parameterSetIdentifier": "1024"}}},
    ])
    _write_case(out_dir, "cbom_c3_weak_rsa1024", "cbom", {"bom.cdx.json": bom}, expected_rules=["C3"])
    cases.append("cbom_c3_weak_rsa1024")

    # 13. cbom_c4_hardcoded_key_selfsigned
    c = out_dir / "cbom_c4_hardcoded_key_selfsigned"
    r = c / "rootfs"
    (r / "usr/lib/opkg").mkdir(parents=True)
    (r / "usr/lib/opkg/status").write_text("Package: busybox\nVersion: 1.36.1-1\nLicense: GPL-2.0-only\n\n")
    _gen_self_signed(r / "etc/ssl/dev.key", r / "etc/ssl/dev.crt", "self.safeiot.local", bits=2048, sig="sha256")
    bom = _base_bom("c4-key-self", [
        _sw("sw-bb", "busybox", "1.36.1", "GPL-2.0-only", "pkg:opkg/busybox@1.36.1-1"),
        {"bom-ref": "c-self", "type": "cryptographic-asset", "name": "self.safeiot.local", "cryptoProperties": {"assetType": "certificate"}},
        {"bom-ref": "c-key", "type": "cryptographic-asset", "name": "dev.key", "cryptoProperties": {"assetType": "related-crypto-material"}},
    ])
    _write_case(out_dir, "cbom_c4_hardcoded_key_selfsigned", "cbom", {"bom.cdx.json": bom}, expected_rules=["C4", "X4"])
    cases.append("cbom_c4_hardcoded_key_selfsigned")

    # 14. cbom_c5_phantom_tls13
    c = out_dir / "cbom_c5_phantom_tls13"
    r = c / "rootfs"
    (r / "usr/lib/opkg").mkdir(parents=True)
    (r / "usr/lib/opkg/status").write_text("Package: busybox\nVersion: 1.36.1-1\nLicense: GPL-2.0-only\n\n")
    (r / "etc/mosquitto").mkdir(parents=True)
    (r / "etc/mosquitto/mosquitto.conf").write_text("listener 8883\ntls_version tlsv1.2\n")
    bom = _base_bom("c5-phantom", [
        _sw("sw-bb", "busybox", "1.36.1", "GPL-2.0-only", "pkg:opkg/busybox@1.36.1-1"),
        {"bom-ref": "c-tls13", "type": "cryptographic-asset", "name": "TLSv1.3",
         "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.3"}}},
        {"bom-ref": "c-tls12", "type": "cryptographic-asset", "name": "TLSv1.2",
         "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.2"}}},
        {"bom-ref": "c-ghost-cert", "type": "cryptographic-asset", "name": "ghost.safeiot.local",
         "cryptoProperties": {"assetType": "certificate"}},
    ])
    _write_case(out_dir, "cbom_c5_phantom_tls13", "cbom", {"bom.cdx.json": bom}, expected_rules=["C5"])
    cases.append("cbom_c5_phantom_tls13")

    # 15. aibom_a1_shadow_models
    c = out_dir / "aibom_a1_shadow_models"
    r = c / "rootfs"
    (r / "usr/lib/python3.11/site-packages/tflite_runtime-2.14.0.dist-info").mkdir(parents=True)
    (r / "usr/lib/python3.11/site-packages/tflite_runtime-2.14.0.dist-info/METADATA").write_text(
        "Name: tflite-runtime\nVersion: 2.14.0\nLicense: Apache-2.0\n"
    )
    (r / "opt/models").mkdir(parents=True)
    (r / "opt/models/shadow.tflite").write_bytes(b"\x1c\x00\x00\x00TFL3\x00\x00\x00\x00")
    bom = _base_bom("a1-shadow", [
        _sw("sw-tfl", "tflite-runtime", "2.14.0", "Apache-2.0", "pkg:pypi/tflite-runtime@2.14.0"),
    ])
    _write_case(out_dir, "aibom_a1_shadow_models", "aibom", {"bom.cdx.json": bom}, expected_rules=["A1", "X2", "X4"])
    cases.append("aibom_a1_shadow_models")

    # 16. aibom_a2_missing_metadata
    c = out_dir / "aibom_a2_missing_metadata"
    r = c / "rootfs"
    (r / "usr/lib/python3.11/site-packages/onnxruntime-1.18.1.dist-info").mkdir(parents=True)
    (r / "usr/lib/python3.11/site-packages/onnxruntime-1.18.1.dist-info/METADATA").write_text(
        "Name: onnxruntime\nVersion: 1.18.1\nLicense: MIT\n"
    )
    (r / "opt/models").mkdir(parents=True)
    (r / "opt/models/m.onnx").write_bytes(_build_onnx(opset=18))
    bom = _base_bom("a2-meta", [
        _sw("sw-ort", "onnxruntime", "1.18.1", "MIT", "pkg:pypi/onnxruntime@1.18.1"),
        {"bom-ref": "ai-m", "type": "machine-learning-model", "name": "m.onnx"},
    ], [{"ref": "ai-m", "dependsOn": ["sw-ort"]}])
    _write_case(out_dir, "aibom_a2_missing_metadata", "aibom", {"bom.cdx.json": bom}, expected_rules=["A2", "X4"])
    cases.append("aibom_a2_missing_metadata")

    # 17. aibom_a3_hash_opset_drift
    c = out_dir / "aibom_a3_hash_opset_drift"
    r = c / "rootfs"
    (r / "usr/lib/python3.11/site-packages/onnxruntime-1.18.1.dist-info").mkdir(parents=True)
    (r / "usr/lib/python3.11/site-packages/onnxruntime-1.18.1.dist-info/METADATA").write_text(
        "Name: onnxruntime\nVersion: 1.18.1\nLicense: MIT\n"
    )
    (r / "opt/models").mkdir(parents=True)
    (r / "opt/models/drift.onnx").write_bytes(_build_onnx(opset=19))
    bom = _base_bom("a3-drift", [
        _sw("sw-ort", "onnxruntime", "1.18.1", "MIT", "pkg:pypi/onnxruntime@1.18.1"),
        {"bom-ref": "ai-d", "type": "machine-learning-model", "name": "drift.onnx",
         "hashes": [{"alg": "SHA-256", "content": "f" * 64}],
         "licenses": [{"license": {"id": "Apache-2.0"}}],
         "modelCard": {"modelParameters": {"architectureFamily": "ResNet", "datasets": [{"ref": "imagenet"}]}},
         "properties": [{"name": "tribom:format", "value": "onnx"}, {"name": "tribom:opset", "value": "17"}]},
    ], [{"ref": "ai-d", "dependsOn": ["sw-ort"]}])
    _write_case(out_dir, "aibom_a3_hash_opset_drift", "aibom", {"bom.cdx.json": bom}, expected_rules=["A3"])
    cases.append("aibom_a3_hash_opset_drift")

    # 18. aibom_a4_pickle_backdoor
    c = out_dir / "aibom_a4_pickle_backdoor"
    r = c / "rootfs"
    (r / "usr/lib/python3.11/site-packages/torch-2.3.0.dist-info").mkdir(parents=True)
    (r / "usr/lib/python3.11/site-packages/torch-2.3.0.dist-info/METADATA").write_text(
        "Name: torch\nVersion: 2.3.0\nLicense: BSD-3-Clause\n"
    )
    (r / "opt/models").mkdir(parents=True)
    evil = b"\x80\x02cposix\nsystem\nq\x00X\x02\x00\x00\x00idq\x01\x85q\x02Rq\x03."
    (r / "opt/models/trojan.pkl").write_bytes(evil)
    bom = _base_bom("a4-pickle", [
        _sw("sw-pt", "pytorch", "2.3.0", "BSD-3-Clause", "pkg:pypi/torch@2.3.0"),
        {"bom-ref": "ai-t", "type": "machine-learning-model", "name": "trojan.pkl",
         "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(evil).hexdigest()}],
         "licenses": [{"license": {"id": "MIT"}}],
         "modelCard": {"modelParameters": {"architectureFamily": "MLP", "datasets": [{"ref": "iot-net"}]}}},
    ], [{"ref": "ai-t", "dependsOn": ["sw-pt"]}])
    _write_case(out_dir, "aibom_a4_pickle_backdoor", "aibom", {"bom.cdx.json": bom}, expected_rules=["A4"])
    cases.append("aibom_a4_pickle_backdoor")

    # 19. cross_x1_tls13_and_pqc_on_old_openssl
    c = out_dir / "cross_x1_tls13_and_pqc_on_old_openssl"
    r = c / "rootfs"
    (r / "usr/lib/opkg").mkdir(parents=True)
    (r / "usr/lib/opkg/status").write_text("Package: libopenssl1.0\nVersion: 1.0.2u-1\nLicense: OpenSSL\n\n")
    bom = _base_bom("x1-crypto-provider", [
        _sw("sw-ossl", "openssl", "1.0.2u", "OpenSSL", "pkg:opkg/libopenssl1.0@1.0.2u-1"),
        {"bom-ref": "c-tls13", "type": "cryptographic-asset", "name": "TLSv1.3",
         "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.3"}},
         "properties": [{"name": "tribom:provider", "value": "sw-ossl"}, {"name": "tribom:pqc_ready", "value": "true"}]},
    ], [{"ref": "c-tls13", "dependsOn": ["sw-ossl"]}])
    _write_case(out_dir, "cross_x1_tls13_and_pqc_on_old_openssl", "cross-bom", {"bom.cdx.json": bom}, expected_rules=["S5", "X1"])
    cases.append("cross_x1_tls13_and_pqc_on_old_openssl")

    # 20. cross_x1_empty_cbom_with_crypto_lib
    c = out_dir / "cross_x1_empty_cbom_with_crypto_lib"
    r = c / "rootfs"
    (r / "usr/lib/opkg").mkdir(parents=True)
    (r / "usr/lib/opkg/status").write_text("Package: libopenssl3\nVersion: 3.3.2-1\nLicense: Apache-2.0\n\n")
    bom = _base_bom("x1-empty-cbom", [
        _sw("sw-ossl", "openssl", "3.3.2", "Apache-2.0", "pkg:opkg/libopenssl3@3.3.2-1"),
    ])
    _write_case(out_dir, "cross_x1_empty_cbom_with_crypto_lib", "cross-bom", {"bom.cdx.json": bom}, expected_rules=["X1"])
    cases.append("cross_x1_empty_cbom_with_crypto_lib")

    # 21. cross_x2_onnx_opset_runtime_mismatch
    c = out_dir / "cross_x2_onnx_opset_runtime_mismatch"
    r = c / "rootfs"
    (r / "usr/lib/python3.11/site-packages/onnxruntime-1.14.1.dist-info").mkdir(parents=True)
    (r / "usr/lib/python3.11/site-packages/onnxruntime-1.14.1.dist-info/METADATA").write_text(
        "Name: onnxruntime\nVersion: 1.14.1\nLicense: MIT\n"
    )
    (r / "opt/models").mkdir(parents=True)
    ob21 = _build_onnx(opset=21)
    (r / "opt/models/det21.onnx").write_bytes(ob21)
    bom = _base_bom("x2-opset", [
        _sw("sw-ort", "onnxruntime", "1.14.1", "MIT", "pkg:pypi/onnxruntime@1.14.1"),
        {"bom-ref": "ai-det21", "type": "machine-learning-model", "name": "det21.onnx",
         "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(ob21).hexdigest()}],
         "licenses": [{"license": {"id": "Apache-2.0"}}],
         "modelCard": {"modelParameters": {"architectureFamily": "YOLOv9", "datasets": [{"ref": "coco-2017"}]}},
         "properties": [{"name": "tribom:format", "value": "onnx"}, {"name": "tribom:opset", "value": "21"}]},
    ], [{"ref": "ai-det21", "dependsOn": ["sw-ort"]}])
    _write_case(out_dir, "cross_x2_onnx_opset_runtime_mismatch", "cross-bom", {"bom.cdx.json": bom}, expected_rules=["X2"])
    cases.append("cross_x2_onnx_opset_runtime_mismatch")

    # 22. cross_x3_weak_model_signing_chain
    c = out_dir / "cross_x3_weak_model_signing_chain"
    r = c / "rootfs"
    (r / "usr/lib/python3.11/site-packages/onnxruntime-1.18.1.dist-info").mkdir(parents=True)
    (r / "usr/lib/python3.11/site-packages/onnxruntime-1.18.1.dist-info/METADATA").write_text(
        "Name: onnxruntime\nVersion: 1.18.1\nLicense: MIT\n"
    )
    _gen_ca_cert(ca_dir, r / "etc/ssl/model_signer.crt", "signer.safeiot.local", bits=1024, sig="sha1")
    (r / "opt/models").mkdir(parents=True)
    ob = _build_onnx(opset=18)
    (r / "opt/models/signed_m.onnx").write_bytes(ob)
    (r / "opt/models/signed_m.onnx.sig").write_bytes(b"SIG")
    bom = _base_bom("x3-trust", [
        _sw("sw-ort", "onnxruntime", "1.18.1", "MIT", "pkg:pypi/onnxruntime@1.18.1"),
        {"bom-ref": "c-signer", "type": "cryptographic-asset", "name": "signer.safeiot.local",
         "cryptoProperties": {"assetType": "certificate", "algorithmProperties": {"algorithm": "RSA", "parameterSetIdentifier": "1024"}}},
        {"bom-ref": "ai-sm", "type": "machine-learning-model", "name": "signed_m.onnx",
         "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(ob).hexdigest()}],
         "licenses": [{"license": {"id": "Apache-2.0"}}],
         "modelCard": {"modelParameters": {"architectureFamily": "MobileNet", "datasets": [{"ref": "coco-2017"}]}},
         "properties": [{"name": "tribom:format", "value": "onnx"}, {"name": "tribom:opset", "value": "18"}, {"name": "tribom:signed", "value": "true"}]},
    ], [{"ref": "ai-sm", "dependsOn": ["sw-ort", "c-signer"]}])
    _write_case(out_dir, "cross_x3_weak_model_signing_chain", "cross-bom", {"bom.cdx.json": bom}, expected_rules=["C2", "C3", "X3"])
    cases.append("cross_x3_weak_model_signing_chain")

    # 23. epistemic_u1_encrypted_and_cloud
    c = out_dir / "epistemic_u1_encrypted_and_cloud"
    c.mkdir(parents=True)
    (c / "encrypted.bin").write_bytes(b"".join(hashlib.sha512(f"enc-{i}".encode()).digest() for i in range(512)))
    bom = _base_bom("u1-epistemic", [
        _sw("sw-bb", "busybox", "1.36.1", "GPL-2.0-only", "pkg:opkg/busybox@1.36.1-1"),
        {"bom-ref": "ai-cloud", "type": "machine-learning-model", "name": "cloud-vlm",
         "properties": [{"name": "tribom:deployment", "value": "cloud-api"}]},
    ], [{"ref": "ai-cloud", "dependsOn": ["sw-bb"]}])
    _write_case(
        out_dir, "epistemic_u1_encrypted_and_cloud", "epistemic",
        {"bom.cdx.json": bom}, expected_rules=["U1", "A3"],
        expected_epistemic=["UNVERIFIABLE"], artifact_rel="encrypted.bin",
    )
    cases.append("epistemic_u1_encrypted_and_cloud")

    # 24. epistemic_m1_stripped_elf_dtneeded
    c = out_dir / "epistemic_m1_stripped_elf_dtneeded"
    r = c / "rootfs"
    (r / "usr/bin").mkdir(parents=True)
    (r / "usr/bin/stripped_iot").write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 40 + b"libmbedtls.so.12\x00")
    bom = _base_bom("m1-stripped", [
        _sw("sw-bb", "busybox", "1.36.1", "GPL-2.0-only", "pkg:opkg/busybox@1.36.1-1"),
    ])
    _write_case(
        out_dir, "epistemic_m1_stripped_elf_dtneeded", "epistemic",
        {"bom.cdx.json": bom}, expected_rules=["S1", "S2", "X1"],
        expected_epistemic=["AUTOMATED_CONFIRMED", "MANUAL_REVIEW_REQUIRED"],
    )
    cases.append("epistemic_m1_stripped_elf_dtneeded")

    shutil.rmtree(ca_dir, ignore_errors=True)
    print(f"Built TriBOM-Bench with {len(cases)} ground-truth cases at {out_dir}")
    return cases


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="benchmarks/work/tribom-bench")
    args = ap.parse_args()
    build_all(Path(args.out))

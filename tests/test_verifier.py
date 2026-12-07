import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from tribom_verify.models import BomDomain, EpistemicStatus
from tribom_verify.verifier import verify_artifact


def _make_clean_iot_device(root: Path):
    """Build a realistic, consistent IoT edge-AI device rootfs + accurate CycloneDX 1.6 BOM."""
    (root / "usr/lib/opkg").mkdir(parents=True)
    (root / "usr/lib/opkg/status").write_text(
        "Package: libopenssl3\nVersion: 3.3.2-1\nLicense: Apache-2.0\n\n"
        "Package: busybox\nVersion: 1.36.1-1\nLicense: GPL-2.0-only\n\n"
    )
    (root / "usr/lib/python3.11/site-packages/onnxruntime-1.18.1.dist-info").mkdir(parents=True)
    (root / "usr/lib/python3.11/site-packages/onnxruntime-1.18.1.dist-info/METADATA").write_text(
        "Metadata-Version: 2.1\nName: onnxruntime\nVersion: 1.18.1\nLicense: MIT\n"
    )
    (root / "etc/mosquitto").mkdir(parents=True)
    (root / "etc/mosquitto/mosquitto.conf").write_text("listener 8883\ntls_version tlsv1.3\n")

    # Non-self-signed CA-issued RSA-2048 SHA-256 cert (clean cert without private key stored on device)
    ca_dir = root.parent / "_ca_tmp"
    ca_dir.mkdir(exist_ok=True)
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
         "-keyout", str(ca_dir / "ca.key"), "-out", str(ca_dir / "ca.crt"),
         "-days", "365", "-subj", "/CN=SafeIoT-Test-CA"],
        check=True, capture_output=True,
    )
    subprocess.run(
        ["openssl", "req", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(ca_dir / "dev.key"), "-out", str(ca_dir / "dev.csr"),
         "-subj", "/CN=device.safeiot.local"],
        check=True, capture_output=True,
    )
    (root / "etc/ssl").mkdir(parents=True)
    cert_path = root / "etc/ssl/device.crt"
    subprocess.run(
        ["openssl", "x509", "-req", "-in", str(ca_dir / "dev.csr"),
         "-CA", str(ca_dir / "ca.crt"), "-CAkey", str(ca_dir / "ca.key"),
         "-CAcreateserial", "-out", str(cert_path), "-days", "365", "-sha256"],
        check=True, capture_output=True,
    )

    # Valid ONNX opset 18 model + sibling signature
    from test_extractors import _build_minimal_onnx
    (root / "opt/models").mkdir(parents=True)
    onnx_bytes = _build_minimal_onnx(opset=18, producer="pytorch", ir_version=9)
    model_path = root / "opt/models/detector.onnx"
    model_path.write_bytes(onnx_bytes)
    (root / "opt/models/detector.onnx.sig").write_bytes(b"VALID_SIG_BYTES")
    model_sha = hashlib.sha256(onnx_bytes).hexdigest()

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "timestamp": "2026-12-07T00:00:00Z",
            "tools": [{"name": "tribom-fixture", "version": "1.0"}],
            "component": {"name": "clean-edge-cam", "version": "1.0.0", "type": "device"},
        },
        "components": [
            {
                "bom-ref": "sw-openssl",
                "type": "library",
                "name": "openssl",
                "version": "3.3.2",
                "purl": "pkg:opkg/libopenssl3@3.3.2-1",
                "supplier": {"name": "OpenSSL"},
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
            {
                "bom-ref": "sw-busybox",
                "type": "library",
                "name": "busybox",
                "version": "1.36.1",
                "purl": "pkg:opkg/busybox@1.36.1-1",
                "supplier": {"name": "BusyBox"},
                "licenses": [{"license": {"id": "GPL-2.0-only"}}],
            },
            {
                "bom-ref": "sw-onnxrt",
                "type": "library",
                "name": "onnxruntime",
                "version": "1.18.1",
                "purl": "pkg:pypi/onnxruntime@1.18.1",
                "supplier": {"name": "Microsoft"},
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
                "bom-ref": "cbom-cert",
                "type": "cryptographic-asset",
                "name": "device.safeiot.local",
                "cryptoProperties": {
                    "assetType": "certificate",
                    "algorithmProperties": {"algorithm": "RSA", "parameterSetIdentifier": "2048"},
                },
            },
            {
                "bom-ref": "ai-detector",
                "type": "machine-learning-model",
                "name": "detector.onnx",
                "version": "1.0.0",
                "hashes": [{"alg": "SHA-256", "content": model_sha}],
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "modelCard": {
                    "modelParameters": {
                        "architectureFamily": "MobileNetV3",
                        "datasets": [{"type": "dataset", "ref": "coco-2017"}],
                    }
                },
                "properties": [
                    {"name": "tribom:format", "value": "onnx"},
                    {"name": "tribom:opset", "value": "18"},
                    {"name": "tribom:signed", "value": "true"},
                ],
            },
        ],
        "dependencies": [
            {"ref": "cbom-tls13", "dependsOn": ["sw-openssl"]},
            {"ref": "ai-detector", "dependsOn": ["sw-onnxrt", "cbom-cert"]},
        ],
    }
    return bom


class TestVerifier(unittest.TestCase):
    def test_clean_iot_device_has_zero_discrepancies_except_pqc_advisory(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "rootfs"
            root.mkdir()
            bom = _make_clean_iot_device(root)
            bom_path = Path(td) / "bom.cdx.json"
            bom_path.write_text(json.dumps(bom))

            report = verify_artifact(root, [bom_path])
            non_info = [f for f in report.findings if f.severity.value not in ("INFO", "LOW")]
            self.assertEqual(non_info, [], f"Unexpected findings on clean device: {non_info}")
            self.assertGreaterEqual(report.compliance.ntia_sbom_score, 0.9)

    def test_detects_sbom_rules_s1_through_s5(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "rootfs"
            root.mkdir()
            (root / "usr/lib/opkg").mkdir(parents=True)
            (root / "usr/lib/opkg/status").write_text(
                "Package: libopenssl1.1\nVersion: 1.0.2u-1\nLicense: OpenSSL\n\n"
                "Package: busybox\nVersion: 1.35.0-1\nLicense: GPL-2.0-only\n\n"
                "Package: dnsmasq\nVersion: 2.77-1\nLicense: GPL-2.0-only\n\n"
            )
            # BOM: omits dnsmasq (S1), declares phantom curl (S2), wrong openssl version 3.0.15 (S3),
            # wrong license MIT for busybox (S4), and actual openssl 1.0.2u + dnsmasq 2.77 have known CVEs (S5)
            bom = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {"bom-ref": "sw-openssl", "type": "library", "name": "openssl", "version": "3.0.15", "licenses": [{"license": {"id": "OpenSSL"}}]},
                    {"bom-ref": "sw-busybox", "type": "library", "name": "busybox", "version": "1.35.0", "licenses": [{"license": {"id": "MIT"}}]},
                    {"bom-ref": "sw-curl", "type": "library", "name": "curl", "version": "8.4.0", "licenses": [{"license": {"id": "MIT"}}]},
                ],
            }
            bom_path = Path(td) / "bom.cdx.json"
            bom_path.write_text(json.dumps(bom))

            report = verify_artifact(root, [bom_path])
            rules = {f.rule_id for f in report.findings}
            for expected in ("S1", "S2", "S3", "S4", "S5"):
                self.assertIn(expected, rules, f"Expected {expected}, got {rules}")

    def test_detects_cbom_rules_c1_through_c5(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "rootfs"
            (root / "etc/ssl").mkdir(parents=True)
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:1024", "-nodes", "-sha1",
                 "-keyout", str(root / "etc/ssl/dev.key"), "-out", str(root / "etc/ssl/dev.crt"),
                 "-days", "1", "-subj", "/CN=legacy-cam.local"],
                check=True, capture_output=True,
            )
            (root / "etc/mosquitto").mkdir(parents=True)
            (root / "etc/mosquitto/mosquitto.conf").write_text("listener 8883\ntls_version tlsv1.0\n")

            # BOM omits cert/key (C1) and falsely claims TLSv1.3 (C5); device uses TLSv1.0 + SHA-1 (C2), RSA-1024 (C3), self-signed + hardcoded key (C4)
            bom = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "bom-ref": "cbom-tls13",
                        "type": "cryptographic-asset",
                        "name": "TLSv1.3",
                        "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.3"}},
                    }
                ],
            }
            bom_path = Path(td) / "bom.cdx.json"
            bom_path.write_text(json.dumps(bom))

            report = verify_artifact(root, [bom_path])
            rules = {f.rule_id for f in report.findings}
            for expected in ("C1", "C2", "C3", "C4", "C5"):
                self.assertIn(expected, rules, f"Expected {expected}, got {rules}")

    def test_detects_aibom_rules_a1_through_a4(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "rootfs"
            (root / "opt/models").mkdir(parents=True)
            # Shadow TFLite model (A1)
            (root / "opt/models/shadow.tflite").write_bytes(b"\x1c\x00\x00\x00TFL3\x00\x00\x00\x00")
            # Declared ONNX model with wrong SHA-256 (A3) and missing metadata (A2)
            from test_extractors import _build_minimal_onnx
            (root / "opt/models/det.onnx").write_bytes(_build_minimal_onnx(opset=18))
            # Malicious pickle model (A4)
            (root / "opt/models/bad.pkl").write_bytes(b"\x80\x02cposix\nsystem\nq\x00X\x02\x00\x00\x00idq\x01\x85q\x02Rq\x03.")

            bom = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "bom-ref": "ai-det",
                        "type": "machine-learning-model",
                        "name": "det.onnx",
                        "hashes": [{"alg": "SHA-256", "content": "0" * 64}],
                    },
                    {
                        "bom-ref": "ai-bad",
                        "type": "machine-learning-model",
                        "name": "bad.pkl",
                    },
                ],
            }
            bom_path = Path(td) / "bom.cdx.json"
            bom_path.write_text(json.dumps(bom))

            report = verify_artifact(root, [bom_path])
            rules = {f.rule_id for f in report.findings}
            for expected in ("A1", "A2", "A3", "A4"):
                self.assertIn(expected, rules, f"Expected {expected}, got {rules}")

    def test_detects_cross_bom_rules_x1_x2_x3_x4(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "rootfs"
            (root / "usr/lib/opkg").mkdir(parents=True)
            # Device ships OpenSSL 1.0.2u (cannot support TLSv1.3! -> X1) and NO onnxruntime (-> X2)
            (root / "usr/lib/opkg/status").write_text(
                "Package: libopenssl1.0\nVersion: 1.0.2u-1\nLicense: OpenSSL\n\n"
            )
            # Device has ONNX opset 18 model with NO signature file (claimed signed -> X3)
            from test_extractors import _build_minimal_onnx
            (root / "opt/models").mkdir(parents=True)
            onnx_bytes = _build_minimal_onnx(opset=18)
            (root / "opt/models/vision.onnx").write_bytes(onnx_bytes)
            sha = hashlib.sha256(onnx_bytes).hexdigest()

            bom = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {"bom-ref": "sw-openssl", "type": "library", "name": "openssl", "version": "1.0.2u"},
                    {
                        "bom-ref": "cbom-tls13",
                        "type": "cryptographic-asset",
                        "name": "TLSv1.3",
                        "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.3"}},
                        "properties": [{"name": "tribom:provider", "value": "sw-openssl"}],
                    },
                    {
                        "bom-ref": "ai-vision",
                        "type": "machine-learning-model",
                        "name": "vision.onnx",
                        "hashes": [{"alg": "SHA-256", "content": sha}],
                        "properties": [
                            {"name": "tribom:format", "value": "onnx"},
                            {"name": "tribom:opset", "value": "18"},
                            {"name": "tribom:signed", "value": "true"},
                        ],
                    },
                ],
                "dependencies": [{"ref": "cbom-tls13", "dependsOn": ["sw-openssl"]}],
            }
            bom_path = Path(td) / "bom.cdx.json"
            bom_path.write_text(json.dumps(bom))

            report = verify_artifact(root, [bom_path])
            rules = {f.rule_id for f in report.findings}
            for expected in ("X1", "X2", "X3", "X4"):
                self.assertIn(expected, rules, f"Expected {expected}, got {rules}")
            cross_findings = [f for f in report.findings if f.domain == BomDomain.CROSS_BOM]
            self.assertGreaterEqual(len(cross_findings), 4)

    def test_cloud_ai_model_and_encrypted_firmware_emit_unverifiable(self):
        with tempfile.TemporaryDirectory() as td:
            blob = Path(td) / "enc.bin"
            blob.write_bytes(b"".join(hashlib.sha512(f"k-{i}".encode()).digest() for i in range(512)))
            bom = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "bom-ref": "ai-cloud",
                        "type": "machine-learning-model",
                        "name": "cloud-vision-v1",
                        "properties": [{"name": "tribom:deployment", "value": "cloud-api"}],
                    }
                ],
            }
            bom_path = Path(td) / "bom.cdx.json"
            bom_path.write_text(json.dumps(bom))

            report = verify_artifact(blob, [bom_path])
            unverifiable = [f for f in report.findings if f.epistemic == EpistemicStatus.UNVERIFIABLE]
            self.assertGreaterEqual(len(unverifiable), 2)


if __name__ == "__main__":
    unittest.main()

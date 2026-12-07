import json
import tempfile
import unittest
from pathlib import Path

from tribom_verify.bom_parser import parse_bom_bundle


class TestBomParser(unittest.TestCase):
    def test_parses_unified_cyclonedx_16_sbom_cbom_aibom(self):
        doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "timestamp": "2026-12-07T00:00:00Z",
                "tools": [{"name": "vendor-bom-gen", "version": "1.0"}],
                "component": {"name": "smart-cam-v2", "version": "2.1.0", "type": "device"},
            },
            "components": [
                {
                    "bom-ref": "sw-openssl",
                    "type": "library",
                    "name": "openssl",
                    "version": "3.0.15",
                    "purl": "pkg:opkg/libopenssl3@3.0.15-1",
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                    "supplier": {"name": "OpenSSL Software Foundation"},
                },
                {
                    "bom-ref": "sw-onnxrt",
                    "type": "library",
                    "name": "onnxruntime",
                    "version": "1.17.1",
                    "licenses": [{"expression": "MIT"}],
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
                    "name": "iot-cam.local",
                    "cryptoProperties": {
                        "assetType": "certificate",
                        "algorithmProperties": {"primitive": "signature", "parameterSetIdentifier": "2048"},
                    },
                },
                {
                    "bom-ref": "ai-person",
                    "type": "machine-learning-model",
                    "name": "person_det.onnx",
                    "version": "1.0.0",
                    "hashes": [{"alg": "SHA-256", "content": "a" * 64}],
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                    "modelCard": {
                        "modelParameters": {
                            "architectureFamily": "YOLOv8n",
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
                {"ref": "ai-person", "dependsOn": ["sw-onnxrt", "cbom-cert"]},
                {"ref": "cbom-tls13", "dependsOn": ["sw-openssl"]},
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "unified.cdx.json"
            p.write_text(json.dumps(doc))
            bom = parse_bom_bundle([p])

            self.assertEqual(bom.bom_format, "CycloneDX")
            self.assertEqual(bom.spec_version, "1.6")
            self.assertEqual(len(bom.software), 2)
            self.assertEqual(len(bom.crypto_assets), 2)
            self.assertEqual(len(bom.ai_models), 1)
            self.assertEqual(bom.ai_models[0].architecture, "YOLOv8n")
            self.assertEqual(bom.ai_models[0].opset_version, 18)
            self.assertTrue(bom.ai_models[0].signed_claim)
            self.assertIn("sw-onnxrt", bom.ai_models[0].runtime_refs)
            self.assertIn("cbom-cert", bom.ai_models[0].signing_key_refs)

    def test_parses_spdx_23_sbom_with_licenses(self):
        spdx = {
            "spdxVersion": "SPDX-2.3",
            "name": "router-spdx",
            "creationInfo": {"created": "2026-12-07T00:00:00Z", "creators": ["Tool: syft-1.0"]},
            "packages": [
                {
                    "SPDXID": "SPDXRef-busybox",
                    "name": "busybox",
                    "versionInfo": "1.36.1",
                    "licenseConcluded": "GPL-2.0-only",
                    "supplier": "Organization: BusyBox",
                },
                {
                    "SPDXID": "SPDXRef-mosquitto",
                    "name": "mosquitto",
                    "versionInfo": "2.0.18",
                    "licenseDeclared": "EPL-2.0",
                },
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sbom.spdx.json"
            p.write_text(json.dumps(spdx))
            bom = parse_bom_bundle([p])

            self.assertEqual(bom.bom_format, "SPDX")
            self.assertEqual(bom.spec_version, "SPDX-2.3")
            names = {s.name: s for s in bom.software}
            self.assertIn("busybox", names)
            self.assertEqual(names["busybox"].licenses, ["GPL-2.0-only"])
            self.assertIn("mosquitto", names)


if __name__ == "__main__":
    unittest.main()

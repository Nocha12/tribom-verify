import hashlib
import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from tribom_verify.aibom_extractor import extract_ai_evidence
from tribom_verify.cbom_extractor import extract_crypto_evidence
from tribom_verify.models import EpistemicStatus
from tribom_verify.sbom_extractor import extract_software_evidence


def _build_minimal_onnx(opset: int = 18, producer: str = "pytorch", ir_version: int = 9) -> bytes:
    """Construct a valid minimal ONNX protobuf wire payload without protobuf dependency."""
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

    # ModelProto:
    # field 1 (varint): ir_version
    # field 2 (string): producer_name
    # field 3 (string): producer_version
    # field 8 (repeated OperatorSetIdProto): field 1 domain="", field 2 version=opset
    opset_msg = ld(1, b"") + vi(2, opset)
    return vi(1, ir_version) + ld(2, producer.encode()) + ld(3, b"2.3.0") + ld(8, opset_msg)


def _build_minimal_gguf(arch: str = "llama", name: str = "tiny-iot-kws", lic: str = "apache-2.0") -> bytes:
    """Construct a valid GGUF v3 header with KV metadata."""
    def gstr(s: str) -> bytes:
        b = s.encode("utf-8")
        return struct.pack("<Q", len(b)) + b

    kvs = [
        ("general.architecture", arch),
        ("general.name", name),
        ("general.license", lic),
    ]
    buf = bytearray()
    buf.extend(b"GGUF")
    buf.extend(struct.pack("<I", 3))  # version 3
    buf.extend(struct.pack("<Q", 0))  # tensor_count
    buf.extend(struct.pack("<Q", len(kvs)))  # metadata_kv_count
    for k, v in kvs:
        buf.extend(gstr(k))
        buf.extend(struct.pack("<I", 8))  # GGUF_TYPE_STRING = 8
        buf.extend(gstr(v))
    return bytes(buf)


def _build_minimal_safetensors(meta: dict) -> bytes:
    header = json.dumps({"__metadata__": meta, "w": {"dtype": "F16", "shape": [2, 2], "data_offsets": [0, 8]}}).encode()
    return struct.pack("<Q", len(header)) + header + b"\x00" * 8


class TestExtractors(unittest.TestCase):
    def test_sbom_extractor_reads_opkg_apk_dpkg_pip_and_elf_banners(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "usr/lib/opkg").mkdir(parents=True)
            (root / "usr/lib/opkg/status").write_text(
                "Package: libopenssl1.1\nVersion: 1.1.1k-1\nLicense: OpenSSL\n\n"
                "Package: busybox\nVersion: 1.35.0-4\nLicense: GPL-2.0-only\n\n"
            )
            (root / "lib/apk/db").mkdir(parents=True)
            (root / "lib/apk/db/installed").write_text(
                "P:mosquitto\nV:2.0.15-r0\nL:EPL-2.0 OR EDL-1.0\n\n"
            )
            (root / "usr/lib/python3.11/site-packages/onnxruntime-1.14.1.dist-info").mkdir(parents=True)
            (root / "usr/lib/python3.11/site-packages/onnxruntime-1.14.1.dist-info/METADATA").write_text(
                "Metadata-Version: 2.1\nName: onnxruntime\nVersion: 1.14.1\nLicense: MIT\n"
            )
            # Fake stripped ELF binary containing Dropbear banner
            (root / "usr/sbin").mkdir(parents=True)
            (root / "usr/sbin/dropbear").write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 40 + b"Dropbear v2020.81\x00")

            sw, runtimes, licenses = extract_software_evidence(root)
            names = {s.name: s for s in sw}
            self.assertIn("openssl", names)
            self.assertEqual(names["openssl"].version, "1.1.1k")
            self.assertIn("busybox", names)
            self.assertEqual(names["busybox"].license, "GPL-2.0-only")
            self.assertIn("mosquitto", names)
            self.assertEqual(names["mosquitto"].version, "2.0.15")
            self.assertIn("onnxruntime", names)
            self.assertEqual(names["onnxruntime"].version, "1.14.1")
            self.assertIn("dropbear", names)
            self.assertEqual(names["dropbear"].version, "2020.81")
            self.assertTrue(any(r.name == "onnxruntime" for r in runtimes))

    def test_cbom_extractor_parses_certs_private_keys_configs_and_elf_symbols(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ssl_dir = root / "etc/ssl"
            ssl_dir.mkdir(parents=True)
            key_path = ssl_dir / "device.key"
            cert_path = ssl_dir / "device.crt"
            # Generate real weak RSA-1024 self-signed SHA-1 cert using openssl
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:1024", "-nodes", "-sha1",
                    "-keyout", str(key_path), "-out", str(cert_path),
                    "-days", "1", "-subj", "/CN=iot-cam.local",
                ],
                check=True,
                capture_output=True,
            )
            (root / "etc/ssh").mkdir(parents=True)
            (root / "etc/ssh/sshd_config").write_text(
                "Protocol 2\nCiphers 3des-cbc,aes128-ctr\nMACs hmac-md5,hmac-sha1\n"
            )
            (root / "etc/mosquitto").mkdir(parents=True)
            (root / "etc/mosquitto/mosquitto.conf").write_text(
                "listener 8883\ntls_version tlsv1.1\n"
            )
            (root / "usr/bin").mkdir(parents=True)
            (root / "usr/bin/iot_daemon").write_bytes(
                b"\x7fELF\x02\x01\x01" + b"\x00" * 32 + b"MD5_Init\x00DES_ecb_encrypt\x00"
            )

            assets = extract_crypto_evidence(root)
            types = {a.asset_type for a in assets}
            self.assertIn("certificate", types)
            self.assertIn("private-key", types)
            self.assertIn("protocol-config", types)
            self.assertIn("algorithm-symbol", types)

            cert = next(a for a in assets if a.asset_type == "certificate")
            self.assertEqual(cert.key_bits, 1024)
            self.assertTrue(cert.is_self_signed)
            self.assertTrue(cert.is_deprecated)
            self.assertFalse(cert.pqc_ready)

            mqtt_cfg = next(a for a in assets if a.asset_type == "protocol-config" and "mosquitto" in a.path)
            self.assertEqual(mqtt_cfg.protocol_version, "TLSv1.1")
            self.assertTrue(mqtt_cfg.is_deprecated)

    def test_aibom_extractor_parses_tflite_onnx_gguf_safetensors_and_pickle_backdoor(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mdir = root / "opt/models"
            mdir.mkdir(parents=True)

            # 1. TFLite binary (magic TFL3 at offset 4)
            tflite_bytes = b"\x1c\x00\x00\x00TFL3\x00\x00\x00\x00CONV_2D\x00DEPTHWISE_CONV_2D\x00"
            (mdir / "wakeword.tflite").write_bytes(tflite_bytes)
            (mdir / "wakeword.tflite.sig").write_bytes(b"SIGDATA")

            # 2. ONNX protobuf binary
            onnx_bytes = _build_minimal_onnx(opset=18, producer="pytorch", ir_version=9)
            (mdir / "person_det.onnx").write_bytes(onnx_bytes)

            # 3. GGUF binary
            (mdir / "tiny.gguf").write_bytes(_build_minimal_gguf("llama", "tiny-iot-kws", "apache-2.0"))

            # 4. Safetensors
            (mdir / "embed.safetensors").write_bytes(_build_minimal_safetensors({"format": "pt", "license": "mit"}))

            # 5. Malicious Pickle (.pkl) containing GLOBAL posix system + REDUCE
            # Protocol 2: \x80\x02 c posix\nsystem\n ... R .
            evil_pkl = b"\x80\x02cposix\nsystem\nq\x00X\x02\x00\x00\x00idq\x01\x85q\x02Rq\x03."
            (mdir / "legacy_classifier.pkl").write_bytes(evil_pkl)

            models = extract_ai_evidence(root)
            by_name = {m.name: m for m in models}
            self.assertIn("wakeword.tflite", by_name)
            self.assertEqual(by_name["wakeword.tflite"].model_format, "tflite")
            self.assertEqual(by_name["wakeword.tflite"].sha256, hashlib.sha256(tflite_bytes).hexdigest())
            self.assertEqual(len(by_name["wakeword.tflite"].signature_paths), 1)

            self.assertIn("person_det.onnx", by_name)
            self.assertEqual(by_name["person_det.onnx"].opset_version, 18)
            self.assertEqual(by_name["person_det.onnx"].producer, "pytorch")

            self.assertIn("tiny.gguf", by_name)
            self.assertEqual(by_name["tiny.gguf"].architecture, "llama")
            self.assertEqual(by_name["tiny.gguf"].license, "apache-2.0")

            self.assertIn("embed.safetensors", by_name)
            self.assertEqual(by_name["embed.safetensors"].license, "mit")

            self.assertIn("legacy_classifier.pkl", by_name)
            self.assertTrue(len(by_name["legacy_classifier.pkl"].unsafe_opcodes) >= 1)


if __name__ == "__main__":
    unittest.main()

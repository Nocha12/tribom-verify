from __future__ import annotations

import io
import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from tribom_verify.aibom_extractor import MAX_MODEL_HEADER_BYTES, extract_ai_evidence
from tribom_verify.bom_parser import parse_bom_bundle
from tribom_verify.models import EpistemicStatus
from tribom_verify.unpacker import ArchiveLimitExceeded, _extract_zip_safely, unpack_artifact
from tribom_verify.verifier import verify_artifact


class TestSecurityAndRegressions(unittest.TestCase):
    def test_absolute_symlink_in_tar_is_blocked_and_not_created(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tar_path = Path(td) / "abs_sym.tar"
            with tarfile.open(tar_path, "w") as tf:
                ti = tarfile.TarInfo(name="etc/leak")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
                tf.addfile(ti)
            res = unpack_artifact(tar_path)
            try:
                self.assertEqual(res.status, EpistemicStatus.AUTOMATED_CONFIRMED)
                self.assertFalse((res.root_dir / "etc/leak").exists())
                self.assertFalse((res.root_dir / "etc/leak").is_symlink())
                self.assertTrue(any("absolute symlink" in w.lower() for w in res.warnings))
            finally:
                res.cleanup()

    def test_zip_bomb_size_limit_aborts_and_returns_unverifiable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            zpath = Path(td) / "bomb.zip"
            with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("big.bin", b"A" * 100_000)
            dest = Path(td) / "out"
            dest.mkdir()
            with self.assertRaises(ArchiveLimitExceeded):
                _extract_zip_safely(zpath, dest, max_single_bytes=10_000, max_total_bytes=20_000)

    def test_oversized_pytorch_zip_pickle_member_is_bounded_and_manual_review(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fw = Path(td) / "fw"
            fw.mkdir()
            pt_path = fw / "huge.pt"
            with zipfile.ZipFile(pt_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("archive/data.pkl", b"\x80\x02" + b"X" * (MAX_MODEL_HEADER_BYTES + 1024))
            models = extract_ai_evidence(fw)
            self.assertEqual(len(models), 1)
            self.assertTrue(models[0].details.get("pickle_scan_truncated"))
            self.assertEqual(models[0].epistemic, EpistemicStatus.MANUAL_REVIEW_REQUIRED)

    def test_model_stem_collision_with_different_format_still_triggers_a1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fw = td_p / "fw"
            (fw / "opt/models").mkdir(parents=True)
            (fw / "opt/models/detector.onnx").write_bytes(b"\x08\x09\x12\x07pytorch")
            bom = td_p / "bom.cdx.json"
            bom.write_text(
                json.dumps(
                    {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.6",
                        "components": [
                            {
                                "bom-ref": "ai-det",
                                "type": "machine-learning-model",
                                "name": "detector.pkl",
                                "properties": [{"name": "tribom:format", "value": "pytorch-pickle"}],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            rep = verify_artifact(fw, [bom])
            rule_ids = {f.rule_id for f in rep.findings}
            self.assertIn("A1", rule_ids)

    def test_distro_backport_dpkg_s5_marked_manual_review(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fw = td_p / "fw"
            (fw / "var/lib/dpkg").mkdir(parents=True)
            (fw / "var/lib/dpkg/status").write_text(
                "Package: openssl\nStatus: install ok installed\nVersion: 3.0.6-1~deb12u2\n",
                encoding="utf-8",
            )
            bom = td_p / "bom.cdx.json"
            bom.write_text(
                json.dumps(
                    {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.6",
                        "components": [
                            {"bom-ref": "sw-ossl", "type": "library", "name": "openssl", "version": "3.0.6", "licenses": [{"license": {"id": "Apache-2.0"}}]}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            rep = verify_artifact(fw, [bom])
            s5 = [f for f in rep.findings if f.rule_id == "S5"]
            self.assertTrue(s5, "Expected S5 finding for vulnerable upstream version")
            self.assertTrue(all(f.epistemic == EpistemicStatus.MANUAL_REVIEW_REQUIRED for f in s5))

    def test_cyclonedx_file_components_not_treated_as_software_packages(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "syft.cdx.json"
            p.write_text(
                json.dumps(
                    {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.6",
                        "components": [
                            {"type": "library", "name": "busybox", "version": "1.36.1"},
                            {"type": "file", "name": "/bin/busybox"},
                            {"type": "file", "name": "/etc/passwd"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            bom = parse_bom_bundle([p])
            self.assertEqual([s.name for s in bom.software], ["busybox"])


    def test_tar_incremental_entry_limit_aborts_cleanly(self) -> None:
        from tribom_verify.unpacker import _extract_tar_safely
        with tempfile.TemporaryDirectory() as td:
            tar_path = Path(td) / "many.tar"
            with tarfile.open(tar_path, "w") as tf:
                for i in range(15):
                    ti = tarfile.TarInfo(name=f"f{i}.txt")
                    ti.size = 1
                    tf.addfile(ti, io.BytesIO(b"x"))
            dest = Path(td) / "out"
            dest.mkdir()
            with self.assertRaises(ArchiveLimitExceeded):
                _extract_tar_safely(tar_path, dest, max_entries=10)

    def test_squashfs_preflight_blocks_oversized_image_before_extraction(self) -> None:
        from tribom_verify.unpacker import _preflight_squashfs_bounds
        fake_proc = mock.Mock()
        fake_proc.stdout = io.BytesIO(b"-rw-r--r-- root/root 999999999 2026-01-01 00:00 squashfs-root/huge.bin\n")
        fake_proc.stderr = io.BytesIO(b"")
        fake_proc.wait.return_value = 0
        with mock.patch("subprocess.Popen", return_value=fake_proc):
            ok, warnings = _preflight_squashfs_bounds("/usr/bin/unsquashfs", Path("/tmp/x.sqsh"), 0, max_single_bytes=1000)
        self.assertFalse(ok)
        self.assertTrue(any("preflight" in w.lower() for w in warnings))
        fake_proc.kill.assert_called_once()

    def test_squashfs_preflight_blocks_oversized_newline_free_stdout(self) -> None:
        from tribom_verify.unpacker import _preflight_squashfs_bounds
        fake_proc = mock.Mock()
        fake_proc.stdout = io.BytesIO(b"A" * 200_000)
        fake_proc.stderr = io.BytesIO(b"")
        fake_proc.wait.return_value = 0
        with mock.patch("subprocess.Popen", return_value=fake_proc):
            ok, warnings = _preflight_squashfs_bounds("/usr/bin/unsquashfs", Path("/tmp/x.sqsh"), 0, max_stdout_bytes=10_000)
        self.assertFalse(ok)
        self.assertTrue(any("exceeded" in w.lower() for w in warnings))
        fake_proc.kill.assert_called_once()

    def test_dropbear_terrapin_cve_2023_48795_matches_2022_83_and_clears_2024_84(self) -> None:
        from tribom_verify.cve_db import match_cves
        hits_83 = [c.cve_id for c in match_cves("dropbear", "2022.83")]
        hits_84 = [c.cve_id for c in match_cves("dropbear", "2024.84")]
        self.assertIn("CVE-2023-48795", hits_83)
        self.assertNotIn("CVE-2023-48795", hits_84)

    def test_opkg_abi_hashed_wolfssl_and_opkg_backport_epistemic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fw = td_p / "fw"
            (fw / "usr/lib/opkg").mkdir(parents=True)
            (fw / "usr/lib/opkg/status").write_text(
                "Package: libwolfssl4.8.1.39c36f2f\nVersion: 4.8.1-stable-1\n\n"
                "Package: dropbear\nVersion: 2022.82-6\n\n",
                encoding="utf-8",
            )
            bom = td_p / "bom.cdx.json"
            bom.write_text(
                json.dumps(
                    {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.6",
                        "components": [
                            {"bom-ref": "sw-w", "type": "library", "name": "wolfssl", "version": "4.8.1-stable", "licenses": [{"license": {"id": "GPL-2.0-only"}}]},
                            {"bom-ref": "sw-d", "type": "library", "name": "dropbear", "version": "2022.82", "licenses": [{"license": {"id": "MIT"}}]},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            rep = verify_artifact(fw, [bom])
            wolf_s5 = [f for f in rep.findings if f.rule_id == "S5" and f.component == "wolfssl"]
            drop_s5 = [f for f in rep.findings if f.rule_id == "S5" and f.component == "dropbear"]
            self.assertTrue(any("CVE-2022-39173" in f.title for f in wolf_s5), wolf_s5)
            self.assertTrue(all(f.epistemic == EpistemicStatus.MANUAL_REVIEW_REQUIRED for f in wolf_s5))
            self.assertTrue(any("CVE-2023-48795" in f.title for f in drop_s5), drop_s5)
            self.assertTrue(all(f.epistemic == EpistemicStatus.MANUAL_REVIEW_REQUIRED for f in drop_s5))

    def test_cbom_detects_wolfssl_mbedtls_weak_symbols_and_uci_weak_crypto(self) -> None:
        from tribom_verify.cbom_extractor import extract_crypto_evidence
        with tempfile.TemporaryDirectory() as td:
            fw = Path(td) / "fw"
            (fw / "usr/lib").mkdir(parents=True)
            (fw / "etc/config").mkdir(parents=True)
            (fw / "usr/lib/libwolfssl.so").write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16 + b"wc_InitMd5\x00wc_Arc4SetKey\x00")
            (fw / "usr/lib/libmbedtls.so").write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16 + b"mbedtls_arc4_setup\x00")
            (fw / "etc/config/uhttpd").write_text("config cert defaults\n\toption bits 1024\n", encoding="utf-8")
            (fw / "etc/config/wireless").write_text("config wifi-iface\n\toption encryption 'wep'\n", encoding="utf-8")
            assets = extract_crypto_evidence(fw)
            algs = {(a.provider_hint, a.algorithm, a.is_deprecated) for a in assets if a.asset_type == "algorithm-symbol"}
            self.assertIn(("wolfssl", "MD5", True), algs)
            self.assertIn(("wolfssl", "RC4", True), algs)
            self.assertIn(("mbedtls", "RC4", True), algs)
            uci_depr = [a for a in assets if a.asset_type == "protocol-config" and a.is_deprecated]
            self.assertGreaterEqual(len(uci_depr), 2, uci_depr)

    def test_git_date_snapshot_version_not_misread_as_numeric_cve_release(self) -> None:
        from tribom_verify.cve_db import match_cves, parse_version_tuple
        self.assertEqual(parse_version_tuple("2022-08-10-901b0f04"), ((), ""))
        self.assertEqual(match_cves("dropbear", "2022-08-10-901b0f04"), [])

    def test_opkg_r_revision_and_conditional_cve_marked_manual_review(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fw = td_p / "fw"
            (fw / "usr/lib/opkg").mkdir(parents=True)
            (fw / "usr/lib/opkg/status").write_text(
                "Package: libexpat\nVersion: 2.5.0-r2\n\n",
                encoding="utf-8",
            )
            bom = td_p / "bom.cdx.json"
            bom.write_text(
                json.dumps(
                    {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.6",
                        "components": [
                            {"bom-ref": "sw-e", "type": "library", "name": "expat", "version": "2.5.0", "licenses": [{"license": {"id": "MIT"}}]}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            rep = verify_artifact(fw, [bom])
            s5 = [f for f in rep.findings if f.rule_id == "S5" and f.component == "expat"]
            self.assertTrue(any("CVE-2024-45491" in f.title for f in s5), s5)
            self.assertTrue(all(f.epistemic == EpistemicStatus.MANUAL_REVIEW_REQUIRED for f in s5))

if __name__ == "__main__":
    unittest.main()

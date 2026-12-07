import hashlib
import io
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from tribom_verify.models import EpistemicStatus
from tribom_verify.unpacker import shannon_entropy, unpack_artifact


class TestUnpacker(unittest.TestCase):
    def test_directory_artifact_returns_verified_root(self):
        with tempfile.TemporaryDirectory() as td:
            rootfs = Path(td) / "rootfs"
            (rootfs / "etc").mkdir(parents=True)
            (rootfs / "etc" / "os-release").write_text("NAME=OpenWrt\nVERSION=23.05.5\n")

            res = unpack_artifact(rootfs)
            self.assertEqual(res.status, EpistemicStatus.AUTOMATED_CONFIRMED)
            self.assertEqual(res.root_dir, rootfs)
            self.assertIsNone(res.cleanup_dir)
            self.assertEqual(res.encrypted_blobs, [])

    def test_tar_archive_unpacks_and_blocks_path_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            tar_path = tmp_path / "firmware.tar.gz"
            good_file = tmp_path / "os-release"
            good_file.write_text("NAME=Alpine\n")

            with tarfile.open(tar_path, "w:gz") as tf:
                tf.add(good_file, arcname="etc/os-release")
                ti = tarfile.TarInfo(name="../../evil.txt")
                payload = b"pwned"
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))

            res = unpack_artifact(tar_path)
            try:
                self.assertEqual(res.status, EpistemicStatus.AUTOMATED_CONFIRMED)
                self.assertEqual((res.root_dir / "etc" / "os-release").read_text(), "NAME=Alpine\n")
                self.assertFalse((res.root_dir.parent / "evil.txt").exists())
                self.assertTrue(any("traversal" in w.lower() for w in res.warnings))
            finally:
                res.cleanup()

    def test_high_entropy_encrypted_firmware_marked_unverifiable(self):
        with tempfile.TemporaryDirectory() as td:
            blob = Path(td) / "encrypted_fw.bin"
            chunks = [hashlib.sha512(f"block-{i}".encode()).digest() for i in range(1024)]
            blob.write_bytes(b"".join(chunks))

            self.assertGreater(shannon_entropy(blob.read_bytes()), 7.85)
            res = unpack_artifact(blob)
            try:
                self.assertEqual(res.status, EpistemicStatus.UNVERIFIABLE)
                self.assertEqual(len(res.encrypted_blobs), 1)
                self.assertGreater(res.encrypted_blobs[0].entropy, 7.85)
            finally:
                res.cleanup()

    def test_zip_archive_unpacks_safely_and_blocks_zipslip(self):
        with tempfile.TemporaryDirectory() as td:
            zpath = Path(td) / "bundle.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("usr/lib/opkg/status", "Package: busybox\nVersion: 1.36.1-1\n")
                zf.writestr("../escape.txt", "escape")

            res = unpack_artifact(zpath)
            try:
                self.assertEqual(res.status, EpistemicStatus.AUTOMATED_CONFIRMED)
                self.assertTrue((res.root_dir / "usr/lib/opkg/status").exists())
                self.assertFalse((res.root_dir.parent / "escape.txt").exists())
                self.assertTrue(any("traversal" in w.lower() or "zipslip" in w.lower() for w in res.warnings))
            finally:
                res.cleanup()


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import math
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
import zipfile
from collections import Counter
from pathlib import Path
from typing import List, Optional, Tuple

from .models import EncryptedBlobInfo, EpistemicStatus, UnpackResult

SQUASHFS_MAGICS = (b"hsqs", b"sqsh", b"shsq", b"qshs")
HIGH_ENTROPY_THRESHOLD = 7.85
MIN_ENTROPY_SAMPLE_BYTES = 4096
MAX_ENTROPY_SAMPLE_BYTES = 262144

# Resource bounds against archive bombs / oversized firmware DoS
MAX_ARCHIVE_ENTRIES = 25000
MAX_SINGLE_FILE_BYTES = 128 * 1024 * 1024
MAX_TOTAL_EXTRACT_BYTES = 512 * 1024 * 1024
MAX_SQUASHFS_SCAN_BYTES = 256 * 1024 * 1024
UNSQUASHFS_TIMEOUT_SEC = 120
COPY_CHUNK_BYTES = 65536


class ArchiveLimitExceeded(Exception):
    """Raised when an archive exceeds safe entry count or decompressed byte limits."""


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    ent = 0.0
    for count in counts.values():
        p = count / total
        ent -= p * math.log2(p)
    return ent


def _is_within_directory(base: Path, target: Path) -> bool:
    try:
        base_resolved = base.resolve()
        target_resolved = target.resolve()
        return str(target_resolved).startswith(str(base_resolved) + os.sep) or target_resolved == base_resolved
    except OSError:
        return False


def _find_embedded_squashfs_offset(path: Path, max_scan_bytes: int = MAX_SQUASHFS_SCAN_BYTES) -> Optional[int]:
    """Stream-scan firmware image in chunks for SquashFS magic without loading entire file into RAM."""
    chunk_size = 1024 * 1024
    overlap = 4
    scanned = 0
    tail = b""
    best: Optional[int] = None
    try:
        with open(path, "rb") as f:
            while scanned < max_scan_bytes:
                to_read = min(chunk_size, max_scan_bytes - scanned)
                chunk = f.read(to_read)
                if not chunk:
                    break
                buf = tail + chunk
                base_off = scanned - len(tail)
                for magic in SQUASHFS_MAGICS:
                    idx = buf.find(magic)
                    if idx != -1:
                        abs_off = base_off + idx
                        if best is None or abs_off < best:
                            best = abs_off
                if best is not None:
                    return best
                scanned += len(chunk)
                tail = buf[-overlap:] if len(buf) >= overlap else buf
    except OSError:
        return None
    return best


def _copy_stream_bounded(src, out, max_file_bytes: int, remaining_total: int) -> int:
    written = 0
    limit = min(max_file_bytes, remaining_total)
    while True:
        buf = src.read(COPY_CHUNK_BYTES)
        if not buf:
            break
        written += len(buf)
        if written > limit:
            raise ArchiveLimitExceeded(
                f"Decompressed size exceeded safety bound (single={max_file_bytes}, remaining_total={remaining_total})"
            )
        out.write(buf)
    return written


def _extract_tar_safely(
    tar_path: Path,
    dest: Path,
    max_entries: int = MAX_ARCHIVE_ENTRIES,
    max_single_bytes: int = MAX_SINGLE_FILE_BYTES,
    max_total_bytes: int = MAX_TOTAL_EXTRACT_BYTES,
) -> List[str]:
    warnings: List[str] = []
    dest_resolved = dest.resolve()
    total_bytes = 0
    entry_count = 0

    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf:
            entry_count += 1
            if entry_count > max_entries:
                raise ArchiveLimitExceeded(f"Tar archive exceeded max entry limit ({max_entries})")

            name = member.name.lstrip("/")
            if not name or member.name.startswith("/") or ".." in Path(member.name).parts:
                warnings.append(f"Blocked path traversal tar entry: {member.name}")
                continue
            target = (dest_resolved / name).resolve()
            if not _is_within_directory(dest_resolved, target):
                warnings.append(f"Blocked path traversal tar entry: {member.name}")
                continue

            if member.issym() or member.islnk():
                link_raw = member.linkname
                link_target = Path(link_raw)
                # Reject absolute symlinks/hardlinks completely (never create a symlink pointing to host /etc etc.)
                if link_target.is_absolute():
                    warnings.append(f"Blocked absolute symlink/hardlink tar entry: {member.name} -> {link_raw}")
                    continue
                resolved_link = (target.parent / link_target).resolve()
                if not _is_within_directory(dest_resolved, resolved_link):
                    warnings.append(f"Blocked symlink escape tar entry: {member.name} -> {link_raw}")
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() or target.is_symlink():
                    target.unlink()
                try:
                    os.symlink(link_raw, target)
                except OSError:
                    warnings.append(f"Skipped symlink tar entry: {member.name}")
                continue

            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                if member.size > max_single_bytes or (total_bytes + member.size) > max_total_bytes:
                    raise ArchiveLimitExceeded(
                        f"Tar member '{member.name}' size {member.size} exceeds safety limits"
                    )
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is not None:
                    with src, open(target, "wb") as out:
                        written = _copy_stream_bounded(src, out, max_single_bytes, max_total_bytes - total_bytes)
                        total_bytes += written
    return warnings


def _extract_zip_safely(
    zip_path: Path,
    dest: Path,
    max_entries: int = MAX_ARCHIVE_ENTRIES,
    max_single_bytes: int = MAX_SINGLE_FILE_BYTES,
    max_total_bytes: int = MAX_TOTAL_EXTRACT_BYTES,
) -> List[str]:
    warnings: List[str] = []
    dest_resolved = dest.resolve()
    total_bytes = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            raise ArchiveLimitExceeded(f"Zip archive exceeded max entry limit ({max_entries})")
        for info in infos:
            raw = info.filename
            if raw.startswith("/") or ".." in Path(raw).parts:
                warnings.append(f"Blocked ZipSlip path traversal entry: {raw}")
                continue
            # Block Unix symlinks inside ZIP archives
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == stat.S_IFLNK:
                warnings.append(f"Blocked symlink zip entry: {raw}")
                continue
            target = (dest_resolved / raw).resolve()
            if not _is_within_directory(dest_resolved, target):
                warnings.append(f"Blocked ZipSlip path traversal entry: {raw}")
                continue
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                if info.file_size > max_single_bytes or (total_bytes + info.file_size) > max_total_bytes:
                    raise ArchiveLimitExceeded(
                        f"Zip member '{raw}' uncompressed size {info.file_size} exceeds safety limits"
                    )
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, open(target, "wb") as out:
                    written = _copy_stream_bounded(src, out, max_single_bytes, max_total_bytes - total_bytes)
                    total_bytes += written
    return warnings


def _sanitize_extracted_tree(root: Path, max_total_bytes: int = MAX_TOTAL_EXTRACT_BYTES) -> Tuple[bool, int, List[str]]:
    """Strip any absolute/escaping symlinks after unsquashfs and enforce total extracted byte cap."""
    warnings: List[str] = []
    root_resolved = root.resolve()
    total_bytes = 0
    regular_files = 0

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dp = Path(dirpath)
        for name in list(filenames) + list(dirnames):
            p = dp / name
            if p.is_symlink():
                try:
                    raw_link = os.readlink(p)
                    lp = Path(raw_link)
                    if lp.is_absolute() or not _is_within_directory(root_resolved, (p.parent / lp).resolve()):
                        p.unlink(missing_ok=True)
                        warnings.append(f"Removed unsafe extracted symlink: {p.relative_to(root_resolved)} -> {raw_link}")
                except OSError:
                    p.unlink(missing_ok=True)
            elif p.is_file():
                regular_files += 1
                try:
                    total_bytes += p.stat().st_size
                except OSError:
                    pass
                if total_bytes > max_total_bytes:
                    warnings.append(f"SquashFS extracted content exceeded safety size limit ({max_total_bytes} bytes)")
                    return False, regular_files, warnings
    return True, regular_files, warnings


MAX_PREFLIGHT_STDOUT_BYTES = 16 * 1024 * 1024


def _preflight_squashfs_bounds(
    unsquashfs: str,
    fw_path: Path,
    offset: int,
    max_entries: int = MAX_ARCHIVE_ENTRIES,
    max_single_bytes: int = MAX_SINGLE_FILE_BYTES,
    max_total_bytes: int = MAX_TOTAL_EXTRACT_BYTES,
    timeout_sec: int = 30,
    max_stdout_bytes: int = MAX_PREFLIGHT_STDOUT_BYTES,
) -> Tuple[bool, List[str]]:
    """Read `unsquashfs -ll` in fixed binary chunks with strict entry, size, stdout, and time caps before extraction."""
    cmd = [unsquashfs, "-ll"]
    if offset > 0:
        cmd.extend(["-o", str(offset)])
    cmd.append(str(fw_path))
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as e:
        return False, [f"unsquashfs -ll preflight failed to start: {e}"]

    entries = 0
    total_bytes = 0
    stdout_bytes = 0
    saw_output = False
    deadline = time.monotonic() + timeout_sec
    buf = b""

    def _abort(msg: str) -> Tuple[bool, List[str]]:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        return False, [msg]

    def _process_line(raw_line: bytes) -> Optional[str]:
        nonlocal entries, total_bytes, saw_output
        line = raw_line.decode("utf-8", errors="replace")
        if line.strip():
            saw_output = True
        parts = line.split()
        if len(parts) < 6:
            return None
        mode = parts[0]
        if not mode or mode[0] not in ("-", "d", "l", "c", "b", "p", "s"):
            return None
        entries += 1
        if entries > max_entries:
            return f"SquashFS entry count exceeded preflight limit ({max_entries}); aborted before extraction"
        if mode[0] == "-":
            try:
                fsize = int(parts[2])
            except ValueError:
                return None
            if fsize > max_single_bytes:
                return f"SquashFS regular file size {fsize} exceeded preflight single-file limit ({max_single_bytes})"
            total_bytes += fsize
            if total_bytes > max_total_bytes:
                return f"SquashFS total listed size {total_bytes} exceeded preflight limit ({max_total_bytes}); aborted before extraction"
        return None

    try:
        assert proc.stdout is not None
        while True:
            if time.monotonic() > deadline:
                return _abort(f"unsquashfs -ll preflight timed out after {timeout_sec}s")
            chunk = proc.stdout.read(COPY_CHUNK_BYTES)
            if not chunk:
                break
            stdout_bytes += len(chunk)
            if stdout_bytes > max_stdout_bytes:
                return _abort(f"unsquashfs -ll preflight output exceeded {max_stdout_bytes} bytes; aborted before extraction")
            buf += chunk
            while b"\n" in buf:
                raw_line, buf = buf.split(b"\n", 1)
                err = _process_line(raw_line)
                if err:
                    return _abort(err)
        if buf:
            err = _process_line(buf)
            if err:
                return _abort(err)
        remaining = max(0.1, deadline - time.monotonic())
        stderr_bytes = proc.stderr.read(4096) if proc.stderr is not None else b""
        stderr_txt = stderr_bytes.decode("utf-8", errors="replace")
        rc = proc.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        return _abort(f"unsquashfs -ll preflight timed out after {timeout_sec}s")
    finally:
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()

    if rc != 0 and not saw_output:
        return False, [f"unsquashfs -ll preflight failed (rc={rc}): {stderr_txt.strip()[:200]}"]
    return True, []


def _extract_squashfs(
    fw_path: Path,
    offset: int,
    dest: Path,
    timeout_sec: int = UNSQUASHFS_TIMEOUT_SEC,
) -> Tuple[bool, List[str]]:
    warnings: List[str] = []
    unsquashfs = shutil.which("unsquashfs")
    if not unsquashfs:
        warnings.append("unsquashfs not available on host; cannot unpack SquashFS image")
        return False, warnings

    # Preflight metadata check BEFORE extracting a single byte to disk
    ok_pre, pre_warnings = _preflight_squashfs_bounds(unsquashfs, fw_path, offset)
    warnings.extend(pre_warnings)
    if not ok_pre:
        return False, warnings

    out_dir = dest / "squashfs-root"
    cmd = [unsquashfs, "-no-xattrs", "-ignore-errors", "-f", "-d", str(out_dir)]
    if offset > 0:
        cmd.extend(["-o", str(offset)])
    cmd.append(str(fw_path))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        shutil.rmtree(out_dir, ignore_errors=True)
        warnings.append(f"unsquashfs timed out after {timeout_sec}s; marked UNVERIFIABLE")
        return False, warnings

    if not out_dir.exists():
        warnings.append(f"unsquashfs failed (rc={proc.returncode}): {proc.stderr.strip()[:200]}")
        return False, warnings

    within_limit, regular_files, tree_warnings = _sanitize_extracted_tree(out_dir)
    warnings.extend(tree_warnings)
    if not within_limit:
        shutil.rmtree(out_dir, ignore_errors=True)
        return False, warnings

    if proc.returncode != 0:
        # Non-root unsquashfs on Linux commonly returns rc=1 when skipping /dev device nodes while
        # extracting all regular filesystem files cleanly. Accept if regular files were extracted.
        if regular_files > 0:
            warnings.append(
                f"unsquashfs exited rc={proc.returncode} (likely non-root device-node skip), "
                f"extracted {regular_files} regular files: {proc.stderr.strip()[:160]}"
            )
            return True, warnings
        warnings.append(f"unsquashfs failed (rc={proc.returncode}): {proc.stderr.strip()[:200]}")
        shutil.rmtree(out_dir, ignore_errors=True)
        return False, warnings
    return True, warnings


def unpack_artifact(artifact: Path | str) -> UnpackResult:
    path = Path(artifact)
    if not path.exists():
        raise FileNotFoundError(f"Artifact does not exist: {path}")

    if path.is_dir():
        return UnpackResult(
            root_dir=path,
            status=EpistemicStatus.AUTOMATED_CONFIRMED,
            artifact_type="directory",
            cleanup_dir=None,
        )

    tmpdir = Path(tempfile.mkdtemp(prefix="tribom-unpack-"))

    # Try tar archive first
    if tarfile.is_tarfile(path):
        try:
            warnings = _extract_tar_safely(path, tmpdir)
            return UnpackResult(
                root_dir=tmpdir,
                status=EpistemicStatus.AUTOMATED_CONFIRMED,
                artifact_type="tar",
                cleanup_dir=tmpdir,
                warnings=warnings,
            )
        except (ArchiveLimitExceeded, tarfile.TarError, OSError) as e:
            shutil.rmtree(tmpdir, ignore_errors=True)
            return UnpackResult(
                root_dir=None,
                status=EpistemicStatus.UNVERIFIABLE,
                artifact_type="tar-limit-or-error",
                cleanup_dir=None,
                warnings=[f"Safe tar extraction aborted: {e}"],
            )

    # Try zip archive
    if zipfile.is_zipfile(path):
        try:
            warnings = _extract_zip_safely(path, tmpdir)
            return UnpackResult(
                root_dir=tmpdir,
                status=EpistemicStatus.AUTOMATED_CONFIRMED,
                artifact_type="zip",
                cleanup_dir=tmpdir,
                warnings=warnings,
            )
        except (ArchiveLimitExceeded, zipfile.BadZipFile, OSError) as e:
            shutil.rmtree(tmpdir, ignore_errors=True)
            return UnpackResult(
                root_dir=None,
                status=EpistemicStatus.UNVERIFIABLE,
                artifact_type="zip-limit-or-error",
                cleanup_dir=None,
                warnings=[f"Safe zip extraction aborted: {e}"],
            )

    # Check SquashFS signature (direct or embedded in firmware image, chunked scan)
    sq_offset = _find_embedded_squashfs_offset(path)
    if sq_offset is not None:
        ok, warnings = _extract_squashfs(path, sq_offset, tmpdir)
        if ok:
            return UnpackResult(
                root_dir=tmpdir / "squashfs-root",
                status=EpistemicStatus.AUTOMATED_CONFIRMED,
                artifact_type="squashfs",
                cleanup_dir=tmpdir,
                warnings=warnings,
            )
        shutil.rmtree(tmpdir, ignore_errors=True)
        return UnpackResult(
            root_dir=None,
            status=EpistemicStatus.UNVERIFIABLE,
            artifact_type="squashfs-unpacked-failed",
            cleanup_dir=None,
            warnings=warnings,
        )

    # Fall back to raw binary / encrypted firmware detection
    size = path.stat().st_size
    with open(path, "rb") as f:
        sample = f.read(MAX_ENTROPY_SAMPLE_BYTES)
    ent = shannon_entropy(sample)
    if size >= MIN_ENTROPY_SAMPLE_BYTES and ent > HIGH_ENTROPY_THRESHOLD:
        blob = EncryptedBlobInfo(
            path=str(path),
            size_bytes=size,
            entropy=round(ent, 4),
            reason=f"High Shannon entropy ({ent:.3f} bits/byte > {HIGH_ENTROPY_THRESHOLD}) with no recognized filesystem header; likely encrypted or obfuscated firmware.",
        )
        shutil.rmtree(tmpdir, ignore_errors=True)
        return UnpackResult(
            root_dir=None,
            status=EpistemicStatus.UNVERIFIABLE,
            artifact_type="encrypted-or-opaque-blob",
            cleanup_dir=None,
            encrypted_blobs=[blob],
            warnings=[blob.reason],
        )

    # Single raw file artifact (e.g. standalone binary, cert, or model)
    shutil.copy2(path, tmpdir / path.name)
    return UnpackResult(
        root_dir=tmpdir,
        status=EpistemicStatus.AUTOMATED_CONFIRMED,
        artifact_type="single-file",
        cleanup_dir=tmpdir,
    )

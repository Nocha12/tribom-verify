from __future__ import annotations

import hashlib
import json
import os
import pickletools
import struct
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Tuple

from .models import AIModelEvidence, EpistemicStatus

MODEL_EXTENSIONS = {
    ".tflite": "tflite",
    ".onnx": "onnx",
    ".gguf": "gguf",
    ".safetensors": "safetensors",
    ".pkl": "pytorch-pickle",
    ".pickle": "pytorch-pickle",
    ".pt": "pytorch-pickle",
    ".pth": "pytorch-pickle",
    ".param": "ncnn",
}

FORMAT_TO_RUNTIMES: Dict[str, List[str]] = {
    "tflite": ["tflite-runtime", "tensorflow"],
    "onnx": ["onnxruntime", "openvino"],
    "gguf": ["llama.cpp"],
    "safetensors": ["safetensors", "pytorch", "transformers"],
    "pytorch-pickle": ["pytorch", "scikit-learn"],
    "ncnn": ["ncnn"],
}

DANGEROUS_PICKLE_GLOBALS = {
    ("posix", "system"),
    ("os", "system"),
    ("os", "popen"),
    ("nt", "system"),
    ("subprocess", "Popen"),
    ("subprocess", "call"),
    ("subprocess", "check_output"),
    ("subprocess", "run"),
    ("builtins", "eval"),
    ("builtins", "exec"),
    ("builtins", "__import__"),
    ("__builtin__", "eval"),
    ("__builtin__", "exec"),
}

MAX_MODEL_HEADER_BYTES = 8 * 1024 * 1024


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 64:
            raise ValueError("Varint overflow")
    raise ValueError("Truncated varint")


def _parse_onnx_proto(data: bytes) -> Dict[str, Any]:
    """Pure-Python protobuf wire-format parser for ONNX ModelProto metadata fields."""
    info: Dict[str, Any] = {}
    pos = 0
    end = len(data)
    opsets: List[int] = []
    try:
        while pos < end:
            tag, pos = _read_varint(data, pos)
            field_num = tag >> 3
            wire_type = tag & 0x07
            if wire_type == 0:  # varint
                val, pos = _read_varint(data, pos)
                if field_num == 1:
                    info["ir_version"] = val
                elif field_num == 5:
                    info["model_version"] = val
            elif wire_type == 1:  # 64-bit
                pos += 8
            elif wire_type == 2:  # length-delimited
                length, pos = _read_varint(data, pos)
                if pos + length > end:
                    break
                payload = data[pos : pos + length]
                pos += length
                if field_num == 2:
                    info["producer"] = payload.decode("utf-8", errors="replace")
                elif field_num == 3:
                    info["producer_version"] = payload.decode("utf-8", errors="replace")
                elif field_num == 4:
                    info["domain"] = payload.decode("utf-8", errors="replace")
                elif field_num == 8:
                    # OperatorSetIdProto: field 1 domain (str), field 2 version (varint)
                    sub_pos = 0
                    sub_domain = ""
                    sub_ver: Optional[int] = None
                    while sub_pos < len(payload):
                        stag, sub_pos = _read_varint(payload, sub_pos)
                        sf = stag >> 3
                        sw = stag & 0x07
                        if sw == 0:
                            sval, sub_pos = _read_varint(payload, sub_pos)
                            if sf == 2:
                                sub_ver = sval
                        elif sw == 2:
                            slen, sub_pos = _read_varint(payload, sub_pos)
                            spay = payload[sub_pos : sub_pos + slen]
                            sub_pos += slen
                            if sf == 1:
                                sub_domain = spay.decode("utf-8", errors="replace")
                        else:
                            break
                    if sub_ver is not None and sub_domain in ("", "ai.onnx"):
                        opsets.append(sub_ver)
                elif field_num == 7:
                    # GraphProto — skip heavy weight data once metadata collected
                    pass
            elif wire_type == 5:  # 32-bit
                pos += 4
            else:
                break
    except (ValueError, IndexError):
        pass
    if opsets:
        info["opset_version"] = max(opsets)
    return info


def _parse_gguf_header(data: bytes) -> Dict[str, Any]:
    """Pure-Python GGUF v2/v3 header & KV metadata parser."""
    info: Dict[str, Any] = {}
    if len(data) < 24 or data[:4] != b"GGUF":
        return info
    version = struct.unpack_from("<I", data, 4)[0]
    info["gguf_version"] = version
    if version < 2:
        return info
    tensor_count, kv_count = struct.unpack_from("<QQ", data, 8)
    info["tensor_count"] = tensor_count
    pos = 24
    # Scalar sizes by GGUF value type id
    scalar_sizes = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}

    def read_str(p: int) -> Tuple[str, int]:
        slen = struct.unpack_from("<Q", data, p)[0]
        p += 8
        s = data[p : p + slen].decode("utf-8", errors="replace")
        return s, p + slen

    try:
        for _ in range(min(kv_count, 512)):
            if pos + 12 > len(data):
                break
            key, pos = read_str(pos)
            vtype = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            if vtype == 8:  # string
                val, pos = read_str(pos)
                if key == "general.architecture":
                    info["architecture"] = val
                elif key == "general.name":
                    info["model_name"] = val
                elif key == "general.license":
                    info["license"] = val
            elif vtype in scalar_sizes:
                pos += scalar_sizes[vtype]
            elif vtype == 9:  # array
                arr_type = struct.unpack_from("<I", data, pos)[0]
                arr_len = struct.unpack_from("<Q", data, pos + 4)[0]
                pos += 12
                if arr_type == 8:
                    for _ in range(min(arr_len, 10000)):
                        _, pos = read_str(pos)
                elif arr_type in scalar_sizes:
                    pos += arr_len * scalar_sizes[arr_type]
                else:
                    break
            else:
                break
    except (struct.error, IndexError):
        pass
    return info


def _parse_safetensors_header(data: bytes) -> Dict[str, Any]:
    if len(data) < 10:
        return {}
    hdr_len = struct.unpack_from("<Q", data, 0)[0]
    if hdr_len == 0 or hdr_len > min(len(data) - 8, 4 * 1024 * 1024):
        return {}
    try:
        hdr = json.loads(data[8 : 8 + hdr_len].decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return {}
    meta = hdr.get("__metadata__") if isinstance(hdr, dict) else {}
    return meta if isinstance(meta, dict) else {}


def _scan_pickle_stream(stream: bytes) -> List[str]:
    unsafe: List[str] = []
    last_strings: List[str] = []
    try:
        for opcode, arg, _pos in pickletools.genops(stream):
            name = opcode.name
            if name == "GLOBAL" and isinstance(arg, str):
                parts = arg.split()
                if len(parts) == 2 and (parts[0], parts[1]) in DANGEROUS_PICKLE_GLOBALS:
                    unsafe.append(f"GLOBAL {parts[0]}.{parts[1]}")
            elif name in ("SHORT_BINUNICODE", "BINUNICODE", "STRING") and isinstance(arg, str):
                last_strings.append(arg)
                if len(last_strings) > 4:
                    last_strings.pop(0)
            elif name == "STACK_GLOBAL" and len(last_strings) >= 2:
                pair = (last_strings[-2], last_strings[-1])
                if pair in DANGEROUS_PICKLE_GLOBALS:
                    unsafe.append(f"STACK_GLOBAL {pair[0]}.{pair[1]}")
            elif name == "REDUCE" and unsafe:
                if "REDUCE" not in unsafe:
                    unsafe.append("REDUCE")
    except Exception:
        pass
    return unsafe


def _scan_pickle_artifact(path: Path) -> Tuple[List[str], bool]:
    """Scan raw pickle or PyTorch ZIP pickle members with strict byte bounds.

    Returns (unsafe_opcodes, truncated_or_oversized).
    """
    truncated = False
    if zipfile.is_zipfile(path):
        unsafe: List[str] = []
        try:
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.filename.endswith(".pkl"):
                        if info.file_size > MAX_MODEL_HEADER_BYTES:
                            truncated = True
                        with zf.open(info, "r") as member_fp:
                            chunk = member_fp.read(MAX_MODEL_HEADER_BYTES + 1)
                        if len(chunk) > MAX_MODEL_HEADER_BYTES:
                            truncated = True
                            chunk = chunk[:MAX_MODEL_HEADER_BYTES]
                        unsafe.extend(_scan_pickle_stream(chunk))
        except (OSError, zipfile.BadZipFile):
            pass
        return unsafe, truncated
    try:
        if path.stat().st_size > MAX_MODEL_HEADER_BYTES:
            truncated = True
        with open(path, "rb") as f:
            chunk = f.read(MAX_MODEL_HEADER_BYTES)
        return _scan_pickle_stream(chunk), truncated
    except OSError:
        return [], False


def _find_signature_siblings(path: Path, root_dir: Path) -> List[str]:
    sigs: List[str] = []
    for suffix in (".sig", ".asc", ".sha256", ".p7s"):
        cand = Path(str(path) + suffix)
        if cand.exists() and cand.is_file():
            sigs.append(str(cand.relative_to(root_dir)).replace(os.sep, "/"))
    return sigs


def extract_ai_evidence(root_dir: Path) -> List[AIModelEvidence]:
    """Extract on-device AI/ML models, binary metadata, hashes, unsafe opcodes, and signature bindings."""
    models: List[AIModelEvidence] = []

    for dirpath, _dirnames, filenames in os.walk(root_dir, followlinks=False):
        dp = Path(dirpath)
        for fname in filenames:
            fpath = dp / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            ext = fpath.suffix.lower()
            if ext not in MODEL_EXTENSIONS:
                continue
            fmt = MODEL_EXTENSIONS[ext]
            rel = str(fpath.relative_to(root_dir)).replace(os.sep, "/")
            try:
                size = fpath.stat().st_size
                with open(fpath, "rb") as f:
                    head = f.read(min(size, MAX_MODEL_HEADER_BYTES))
            except OSError:
                continue

            arch: Optional[str] = None
            opset: Optional[int] = None
            producer: Optional[str] = None
            lic: Optional[str] = None
            unsafe_ops: List[str] = []
            details: Dict[str, Any] = {}
            epistemic = EpistemicStatus.AUTOMATED_CONFIRMED

            if fmt == "tflite":
                if len(head) >= 8 and head[4:8] == b"TFL3":
                    details["tflite_magic"] = "TFL3"
                else:
                    epistemic = EpistemicStatus.MANUAL_REVIEW_REQUIRED
                    details["note"] = "Missing TFL3 FlatBuffers magic at offset 4"
            elif fmt == "onnx":
                meta = _parse_onnx_proto(head)
                opset = meta.get("opset_version")
                producer = meta.get("producer")
                details.update(meta)
            elif fmt == "gguf":
                meta = _parse_gguf_header(head)
                arch = meta.get("architecture")
                lic = meta.get("license")
                details.update(meta)
            elif fmt == "safetensors":
                meta = _parse_safetensors_header(head)
                lic = meta.get("license")
                arch = meta.get("architecture") or meta.get("format")
                details.update(meta)
            elif fmt == "pytorch-pickle":
                unsafe_ops, pkl_truncated = _scan_pickle_artifact(fpath)
                details["serialization"] = "pickle"
                if pkl_truncated:
                    details["pickle_scan_truncated"] = True
                    if not unsafe_ops:
                        epistemic = EpistemicStatus.MANUAL_REVIEW_REQUIRED
            elif fmt == "ncnn":
                # Verify NCNN magic 7767517 on first line
                first_line = head[:32].decode("ascii", errors="ignore").strip()
                if not first_line.startswith("7767517"):
                    continue
                details["ncnn_magic"] = "7767517"

            models.append(
                AIModelEvidence(
                    name=fname,
                    path=rel,
                    model_format=fmt,
                    sha256=_sha256_file(fpath),
                    size_bytes=size,
                    architecture=arch,
                    opset_version=opset,
                    producer=producer,
                    license=lic,
                    required_runtimes=list(FORMAT_TO_RUNTIMES.get(fmt, [])),
                    unsafe_opcodes=unsafe_ops,
                    signature_paths=_find_signature_siblings(fpath, root_dir),
                    epistemic=epistemic,
                    details=details,
                )
            )

    return sorted(models, key=lambda m: m.path)

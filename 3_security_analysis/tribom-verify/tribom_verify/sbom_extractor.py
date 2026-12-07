from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .models import EpistemicStatus, SoftwareEvidence

# Canonical package name normalization for embedded IoT ecosystems
NAME_ALIASES: Dict[str, str] = {
    "libopenssl": "openssl",
    "libopenssl1.1": "openssl",
    "libopenssl3": "openssl",
    "openssl-util": "openssl",
    "libssl": "openssl",
    "libssl1.1": "openssl",
    "libssl3": "openssl",
    "libcrypto": "openssl",
    "libcrypto1.1": "openssl",
    "libcrypto3": "openssl",
    "libmbedtls": "mbedtls",
    "libmbedtls12": "mbedtls",
    "libmbedtls21": "mbedtls",
    "libwolfssl": "wolfssl",
    "libexpat": "expat",
    "libexpat1": "expat",
    "libcurl": "curl",
    "libcurl4": "curl",
    "libsqlite3": "sqlite",
    "sqlite3": "sqlite",
    "libz": "zlib",
    "zlib1g": "zlib",
    "mosquitto-ssl": "mosquitto",
    "mosquitto-nossl": "mosquitto",
    "libmosquitto": "mosquitto",
    "dnsmasq-full": "dnsmasq",
    "tflite-runtime": "tflite-runtime",
    "tflite_runtime": "tflite-runtime",
    "tensorflow-lite": "tflite-runtime",
    "libtensorflowlite": "tflite-runtime",
    "onnxruntime-gpu": "onnxruntime",
    "onnxruntime-silicon": "onnxruntime",
    "libonnxruntime": "onnxruntime",
    "llama-cpp-python": "llama.cpp",
    "libllama": "llama.cpp",
    "libncnn": "ncnn",
    "libtorch": "pytorch",
    "torch": "pytorch",
}

AI_RUNTIME_NAMES = {
    "tflite-runtime",
    "tensorflow",
    "onnxruntime",
    "pytorch",
    "llama.cpp",
    "ncnn",
    "openvino",
    "tvm",
    "safetensors",
    "transformers",
    "scikit-learn",
    "xgboost",
}

# Binary banner patterns for stripped / static IoT ELF binaries
ELF_BANNER_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("openssl", re.compile(rb"OpenSSL\s+([0-9]+\.[0-9]+\.[0-9]+[a-z]?)", re.I)),
    ("busybox", re.compile(rb"BusyBox\s+v([0-9]+\.[0-9]+\.[0-9]+)")),
    ("dropbear", re.compile(rb"Dropbear\s+v?([0-9]{4}\.[0-9]+)")),
    ("mbedtls", re.compile(rb"mbed\s*TLS\s+([0-9]+\.[0-9]+\.[0-9]+)", re.I)),
    ("wolfssl", re.compile(rb"wolfSSL\s+v?([0-9]+\.[0-9]+\.[0-9]+)", re.I)),
    ("mosquitto", re.compile(rb"mosquitto\s+version\s+([0-9]+\.[0-9]+\.[0-9]+)", re.I)),
    ("dnsmasq", re.compile(rb"dnsmasq-([0-9]+\.[0-9]+(?:\.[0-9]+)?)")),
    ("curl", re.compile(rb"libcurl/([0-9]+\.[0-9]+\.[0-9]+)")),
    ("sqlite", re.compile(rb"SQLite\s+format\s+3.*?(3\.[0-9]+\.[0-9]+)")),
    ("zlib", re.compile(rb"(?:inflate|deflate)\s+(1\.[0-9]+\.[0-9]+)")),
    ("openssh", re.compile(rb"OpenSSH_([0-9]+\.[0-9]+p?[0-9]*)")),
    ("nginx", re.compile(rb"nginx/([0-9]+\.[0-9]+\.[0-9]+)")),
    ("onnxruntime", re.compile(rb"onnxruntime[_/\s-]?v?([0-9]+\.[0-9]+\.[0-9]+)", re.I)),
    ("tflite-runtime", re.compile(rb"tensorflow[_-]?lite[_/\s-]?v?([0-9]+\.[0-9]+\.[0-9]+)", re.I)),
]

SO_RUNTIME_HINTS: Dict[str, str] = {
    "libtensorflowlite": "tflite-runtime",
    "libonnxruntime": "onnxruntime",
    "libtorch": "pytorch",
    "libllama": "llama.cpp",
    "libncnn": "ncnn",
    "libssl": "openssl",
    "libcrypto": "openssl",
    "libmbedtls": "mbedtls",
    "libwolfssl": "wolfssl",
    "libcurl": "curl",
    "libmosquitto": "mosquitto",
    "libsqlite3": "sqlite",
    "libz": "zlib",
}

MAX_ELF_SCAN_BYTES = 16 * 1024 * 1024


def normalize_pkg_name(raw: str) -> str:
    low = raw.strip().lower()
    if low in NAME_ALIASES:
        return NAME_ALIASES[low]
    # Strip trailing SONAME / ABI digits for known libs
    for prefix, canonical in (
        ("libopenssl", "openssl"),
        ("libmbedtls", "mbedtls"),
        ("libwolfssl", "wolfssl"),
        ("libmosquitto", "mosquitto"),
        ("libcurl", "curl"),
        ("libsqlite", "sqlite"),
        ("libexpat", "expat"),
    ):
        if low.startswith(prefix):
            return canonical
    return low


def clean_version(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    v = raw.strip()
    # Strip epoch (e.g., 1:3.0.11-1~deb12u2) and distro revision suffix (-r0, -1, -4ubuntu1)
    if ":" in v:
        v = v.split(":", 1)[1]
    v = re.split(r"-(?:r[0-9]+|[0-9]+(?:[a-z0-9.~+]*)$)", v, maxsplit=1)[0]
    return v.strip() or raw.strip()


def _parse_control_stanzas(text: str) -> List[Dict[str, str]]:
    stanzas: List[Dict[str, str]] = []
    current: Dict[str, str] = {}
    last_key: Optional[str] = None
    for line in text.splitlines():
        if not line.strip():
            if current:
                stanzas.append(current)
                current = {}
                last_key = None
            continue
        if line[0] in (" ", "\t") and last_key:
            current[last_key] += "\n" + line.strip()
        elif ":" in line:
            k, v = line.split(":", 1)
            last_key = k.strip().lower()
            current[last_key] = v.strip()
    if current:
        stanzas.append(current)
    return stanzas


def _parse_opkg_or_dpkg(path: Path, rel: str, source: str) -> List[SoftwareEvidence]:
    items: List[SoftwareEvidence] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return items
    for st in _parse_control_stanzas(text):
        raw_name = st.get("package")
        if not raw_name:
            continue
        status = st.get("status", "")
        if "deinstall" in status or "not-installed" in status:
            continue
        raw_ver = st.get("version")
        lic = st.get("license")
        norm = normalize_pkg_name(raw_name)
        items.append(
            SoftwareEvidence(
                name=norm,
                version=clean_version(raw_ver),
                source=source,
                path=rel,
                license=lic,
                purl=f"pkg:{source}/{raw_name}@{raw_ver}" if raw_ver else f"pkg:{source}/{raw_name}",
                epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                details={"raw_name": raw_name, "raw_version": raw_ver},
            )
        )
    return items


def _parse_apk_installed(path: Path, rel: str) -> List[SoftwareEvidence]:
    items: List[SoftwareEvidence] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return items
    cur: Dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            if cur.get("P"):
                raw_name = cur["P"]
                raw_ver = cur.get("V")
                items.append(
                    SoftwareEvidence(
                        name=normalize_pkg_name(raw_name),
                        version=clean_version(raw_ver),
                        source="apk",
                        path=rel,
                        license=cur.get("L"),
                        purl=f"pkg:apk/alpine/{raw_name}@{raw_ver}" if raw_ver else f"pkg:apk/alpine/{raw_name}",
                        epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                        details={"raw_name": raw_name, "raw_version": raw_ver},
                    )
                )
            cur = {}
            continue
        if len(line) >= 2 and line[1] == ":":
            cur[line[0]] = line[2:].strip()
    if cur.get("P"):
        raw_name = cur["P"]
        raw_ver = cur.get("V")
        items.append(
            SoftwareEvidence(
                name=normalize_pkg_name(raw_name),
                version=clean_version(raw_ver),
                source="apk",
                path=rel,
                license=cur.get("L"),
                purl=f"pkg:apk/alpine/{raw_name}@{raw_ver}" if raw_ver else f"pkg:apk/alpine/{raw_name}",
                epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                details={"raw_name": raw_name, "raw_version": raw_ver},
            )
        )
    return items


def _parse_python_metadata(path: Path, rel: str) -> Optional[SoftwareEvidence]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    name: Optional[str] = None
    version: Optional[str] = None
    lic: Optional[str] = None
    for line in text.splitlines():
        if not line.strip():
            break
        if line.startswith("Name:"):
            name = line.split(":", 1)[1].strip()
        elif line.startswith("Version:"):
            version = line.split(":", 1)[1].strip()
        elif line.startswith("License-Expression:"):
            lic = line.split(":", 1)[1].strip()
        elif line.startswith("License:") and not lic:
            val = line.split(":", 1)[1].strip()
            if val and val.upper() != "UNKNOWN":
                lic = val
    if not name:
        return None
    return SoftwareEvidence(
        name=normalize_pkg_name(name),
        version=version,
        source="pip",
        path=rel,
        license=lic,
        purl=f"pkg:pypi/{name.lower()}@{version}" if version else f"pkg:pypi/{name.lower()}",
        epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
        details={"raw_name": name, "raw_version": version},
    )


def _parse_package_json(path: Path, rel: str) -> Optional[SoftwareEvidence]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return None
    name = data.get("name")
    version = data.get("version")
    if not isinstance(name, str) or not name.strip():
        return None
    lic = data.get("license")
    if isinstance(lic, dict):
        lic = lic.get("type")
    return SoftwareEvidence(
        name=normalize_pkg_name(name),
        version=str(version) if version else None,
        source="npm",
        path=rel,
        license=str(lic) if lic else None,
        purl=f"pkg:npm/{name}@{version}" if version else f"pkg:npm/{name}",
        epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
        details={"raw_name": name, "raw_version": version},
    )


def _detect_license_from_text(text: str) -> Optional[str]:
    sample = text[:4000].lower()
    if "mit license" in sample or "permission is hereby granted, free of charge" in sample:
        return "MIT"
    if "apache license" in sample and "version 2.0" in sample:
        return "Apache-2.0"
    if "gnu general public license" in sample:
        if "version 3" in sample:
            return "GPL-3.0-only"
        if "version 2" in sample:
            return "GPL-2.0-only"
        return "GPL"
    if "bsd 3-clause" in sample or "neither the name of" in sample:
        return "BSD-3-Clause"
    if "bsd 2-clause" in sample:
        return "BSD-2-Clause"
    if "mozilla public license" in sample and "2.0" in sample:
        return "MPL-2.0"
    if "eclipse public license" in sample and "2.0" in sample:
        return "EPL-2.0"
    return None


def _scan_elf_binary(path: Path, rel: str) -> List[SoftwareEvidence]:
    items: List[SoftwareEvidence] = []
    try:
        size = path.stat().st_size
        if size < 16 or size > MAX_ELF_SCAN_BYTES:
            return items
        with open(path, "rb") as f:
            head = f.read(4)
            if head != b"\x7fELF":
                return items
            f.seek(0)
            data = f.read(MAX_ELF_SCAN_BYTES)
    except OSError:
        return items

    # 1. Shared library SONAME / filename hint
    fname_low = path.name.lower()
    for prefix, canonical in SO_RUNTIME_HINTS.items():
        if fname_low.startswith(prefix) and ".so" in fname_low:
            ver_m = re.search(r"\.so\.([0-9]+(?:\.[0-9]+)*)", fname_low)
            items.append(
                SoftwareEvidence(
                    name=canonical,
                    version=ver_m.group(1) if ver_m else None,
                    source="elf-shared-lib",
                    path=rel,
                    epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                    details={"soname_file": path.name},
                )
            )
            break

    # 2. Version banner extraction inside ELF binary
    for comp_name, pattern in ELF_BANNER_PATTERNS:
        m = pattern.search(data)
        if m:
            ver = m.group(1).decode("ascii", errors="ignore")
            items.append(
                SoftwareEvidence(
                    name=comp_name,
                    version=ver,
                    source="elf-banner",
                    path=rel,
                    epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                    details={"matched_banner": m.group(0).decode("ascii", errors="ignore")[:80]},
                )
            )

    # 3. Dynamic DT_NEEDED library references inside ELF binary
    for so_m in re.finditer(rb"(lib[a-zA-Z0-9_+-]{2,32}\.so(?:\.[0-9]+)?)\x00", data):
        so_name = so_m.group(1).decode("ascii", errors="ignore").lower()
        for prefix, canonical in SO_RUNTIME_HINTS.items():
            if so_name.startswith(prefix):
                items.append(
                    SoftwareEvidence(
                        name=canonical,
                        version=None,
                        source="elf-needed",
                        path=rel,
                        epistemic=EpistemicStatus.MANUAL_REVIEW_REQUIRED,
                        details={"dt_needed_hint": so_name},
                    )
                )
                break

    return items


def extract_software_evidence(root_dir: Path) -> Tuple[List[SoftwareEvidence], List[SoftwareEvidence], Dict[str, List[str]]]:
    """Extract software components, AI runtimes, and license observations from an unpacked IoT rootfs."""
    raw_items: List[SoftwareEvidence] = []
    detected_licenses: Dict[str, List[str]] = {}

    for dirpath, _dirnames, filenames in os.walk(root_dir, followlinks=False):
        dp = Path(dirpath)
        for fname in filenames:
            fpath = dp / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = str(fpath.relative_to(root_dir))
            rel_posix = rel.replace(os.sep, "/")

            if rel_posix.endswith("opkg/status") or rel_posix.endswith("opkg/status.bak"):
                raw_items.extend(_parse_opkg_or_dpkg(fpath, rel_posix, "opkg"))
            elif rel_posix.endswith("dpkg/status"):
                raw_items.extend(_parse_opkg_or_dpkg(fpath, rel_posix, "dpkg"))
            elif rel_posix.endswith("apk/db/installed"):
                raw_items.extend(_parse_apk_installed(fpath, rel_posix))
            elif fname == "METADATA" and ".dist-info/" in rel_posix:
                ev = _parse_python_metadata(fpath, rel_posix)
                if ev:
                    raw_items.append(ev)
            elif fname == "package.json" and "node_modules/" in rel_posix:
                ev = _parse_package_json(fpath, rel_posix)
                if ev:
                    raw_items.append(ev)
            elif fname.upper() in ("LICENSE", "LICENSE.TXT", "LICENSE.MD", "COPYING"):
                try:
                    lic = _detect_license_from_text(fpath.read_text(encoding="utf-8", errors="replace"))
                    if lic:
                        detected_licenses.setdefault(fpath.parent.name.lower(), []).append(lic)
                except OSError:
                    pass
            else:
                raw_items.extend(_scan_elf_binary(fpath, rel_posix))

    # Deduplicate by (name, version, source) while keeping richest evidence (preferring package DB over elf-needed)
    priority = {"opkg": 5, "apk": 5, "dpkg": 5, "pip": 5, "npm": 4, "elf-banner": 4, "elf-shared-lib": 3, "elf-needed": 1}
    best_by_name: Dict[str, SoftwareEvidence] = {}
    for item in raw_items:
        existing = best_by_name.get(item.name)
        if existing is None:
            best_by_name[item.name] = item
            continue
        score_new = (priority.get(item.source, 0), 1 if item.version else 0, 1 if item.license else 0)
        score_old = (priority.get(existing.source, 0), 1 if existing.version else 0, 1 if existing.license else 0)
        if score_new > score_old:
            # Carry forward license if existing had one and new doesn't
            if existing.license and not item.license:
                item.license = existing.license
            best_by_name[item.name] = item
        elif not existing.license and item.license:
            existing.license = item.license

    software = sorted(best_by_name.values(), key=lambda x: x.name)
    runtimes = [s for s in software if s.name in AI_RUNTIME_NAMES]
    for s in software:
        if s.license:
            detected_licenses.setdefault(s.name, [])
            if s.license not in detected_licenses[s.name]:
                detected_licenses[s.name].append(s.license)

    return software, runtimes, detected_licenses

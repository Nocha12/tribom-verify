from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple


@dataclass(frozen=True)
class CveRecord:
    cve_id: str
    package: str
    affected_lt: str
    affected_gte: Optional[str]
    severity: str
    summary: str
    precondition: Optional[str] = None


# Curated snapshot of well-documented, real NVD CVEs affecting embedded IoT libraries/runtimes.
# Offline snapshot date: 2026-12-07. Limitations documented in paper & README (not a live NVD feed).
# Records with `precondition` set depend on build flags, runtime configuration, or architecture and
# are therefore downgraded to MANUAL_REVIEW_REQUIRED rather than AUTOMATED_CONFIRMED.
VERIFIED_IOT_CVES: List[CveRecord] = [
    # NVD CPE ranges with multiple vulnerable branches are encoded as one record per branch.
    # (1.0.2zd+ fixes exist only in premium-support builds and are not distinguished here.)
    CveRecord("CVE-2022-0778", "openssl", "1.1.1n", "1.0.2", "HIGH", "Infinite loop in BN_mod_sqrt() parsing malformed X.509 certificates"),
    CveRecord("CVE-2022-0778", "openssl", "3.0.2", "3.0.0", "HIGH", "Infinite loop in BN_mod_sqrt() parsing malformed X.509 certificates"),
    CveRecord("CVE-2022-3602", "openssl", "3.0.7", "3.0.0", "HIGH", "X.509 email address 4-byte buffer overflow in OpenSSL 3.0.x"),
    CveRecord("CVE-2023-0286", "openssl", "3.0.8", "3.0.0", "HIGH", "X.400 address type confusion in X.509 GeneralName"),
    CveRecord("CVE-2016-2107", "openssl", "1.0.2h", "1.0.0", "HIGH", "AES-NI padding oracle in OpenSSL < 1.0.2h"),
    CveRecord("CVE-2022-28391", "busybox", "1.35.1", "1.0.0", "HIGH", "Remote arbitrary command/terminal injection via netstat/nslookup"),
    CveRecord("CVE-2021-42374", "busybox", "1.33.2", "1.27.0", "MEDIUM", "Out-of-bounds heap read in unlzma applet"),
    CveRecord("CVE-2021-36369", "dropbear", "2022.82", "2015.0", "MEDIUM", "Authentication bypass / pubkey option bypass in Dropbear SSH"),
    # Upstream Dropbear had no 2023 release; strict KEX for Terrapin landed in upstream 2024.84
    # (versions through 2022.83 are vulnerable upstream; Debian/OpenWrt backports are flagged MANUAL_REVIEW_REQUIRED).
    CveRecord("CVE-2023-48795", "dropbear", "2024.84", "2015.0", "MEDIUM", "Terrapin SSH prefix truncation vulnerability (upstream fixed in 2024.84)"),
    CveRecord("CVE-2017-14491", "dnsmasq", "2.78", "2.0", "CRITICAL", "2-byte heap-based buffer overflow in DNS response generation"),
    CveRecord("CVE-2020-25681", "dnsmasq", "2.83", "2.0", "HIGH", "DNSpooq heap-based buffer overflow in DNSSEC validation"),
    CveRecord("CVE-2023-28450", "dnsmasq", "2.90", "2.0", "HIGH", "Default EDNS0 UDP packet size enables DNS cache poisoning"),
    CveRecord("CVE-2023-3592", "mosquitto", "2.0.16", "2.0.0", "HIGH", "Memory leak via malformed MQTT v5 CONNECT packet"),
    CveRecord("CVE-2023-28366", "mosquitto", "2.0.16", "1.3.2", "HIGH", "Memory leak on QoS 2 publish flooding"),
    CveRecord("CVE-2023-38545", "curl", "8.4.0", "7.69.0", "CRITICAL", "SOCKS5 heap-based buffer overflow in libcurl"),
    CveRecord("CVE-2022-37434", "zlib", "1.2.13", "1.0.0", "CRITICAL", "Heap-based buffer over-read/overflow in inflate() gzip extra field"),
    CveRecord("CVE-2024-28960", "mbedtls", "2.28.8", "2.18.0", "HIGH", "PSA Crypto API mishandles shared memory (Mbed TLS 2.18.0-2.28.7)"),
    CveRecord("CVE-2024-28960", "mbedtls", "3.6.0", "3.0.0", "HIGH", "PSA Crypto API mishandles shared memory (Mbed TLS 3.x < 3.6.0)"),
    CveRecord("CVE-2022-35737", "sqlite", "3.39.2", "1.0.0", "HIGH", "Array-bounds overflow on large string inputs to SQLite C API"),
    CveRecord("CVE-2024-6387", "openssh", "9.8", "8.5", "CRITICAL", "regreSSHion signal handler race condition in sshd"),
    CveRecord("CVE-2022-41741", "nginx", "1.22.1", "1.1.3", "HIGH", "Memory corruption in ngx_http_mp4_module"),
    CveRecord("CVE-2022-41741", "nginx", "1.23.2", "1.23.0", "HIGH", "Memory corruption in ngx_http_mp4_module"),
    CveRecord("CVE-2022-39173", "wolfssl", "5.5.1", "4.0.0", "HIGH", "Buffer overflow in wolfSSL TLS 1.3 RefineSuites() cipher suite parsing", precondition="requires TLS 1.3 server with session ticket resumption enabled"),
    CveRecord("CVE-2022-42905", "wolfssl", "5.5.2", "4.0.0", "CRITICAL", "Heap buffer over-read in wolfSSL TLS 1.3 callback functions", precondition="requires non-default WOLFSSL_CALLBACKS build flag"),
    CveRecord("CVE-2022-25235", "expat", "2.4.5", "2.0.0", "CRITICAL", "Malformed UTF-8 sequence validation flaw in libexpat xmltok_impl.c"),
    CveRecord("CVE-2024-45491", "expat", "2.6.3", "2.0.0", "CRITICAL", "Integer overflow in libexpat dtdCopy() on 32-bit platforms", precondition="requires 32-bit platform where UINT_MAX == SIZE_MAX"),
    CveRecord("CVE-2023-0464", "openssl", "3.0.9", "3.0.0", "HIGH", "Excessive resource usage verifying X.509 policy constraints", precondition="requires explicit X.509 policy verification enabled"),
]

_GIT_DATE_RE = re.compile(r"^\s*\d{4}-\d{2}-\d{2}(?:[-.+]|$)")


def parse_version_tuple(ver: str) -> Tuple[Tuple[int, ...], str]:
    """Parse release version like '''1.1.1k''' or '''2022.83''' into (numeric_tuple, letter_suffix).

    Rejects Git date-snapshot identifiers (e.g., '''2022-08-10-901b0f04''') so date prefixes
    are never misinterpreted as numeric major versions during CVE range comparisons.
    """
    cleaned = ver.strip()
    if _GIT_DATE_RE.match(cleaned):
        return ((), "")
    m = re.match(r"^([0-9]+(?:\.[0-9]+)*)([a-z])?(?:$|[-+_~])", cleaned, re.I)
    if not m:
        return ((), "")
    nums = tuple(int(p) for p in m.group(1).split("."))
    suffix = (m.group(2) or "").lower()
    return (nums, suffix)


def version_lt(a: str, b: str) -> bool:
    na, sa = parse_version_tuple(a)
    nb, sb = parse_version_tuple(b)
    if not na or not nb:
        return False
    max_len = max(len(na), len(nb))
    pa = na + (0,) * (max_len - len(na))
    pb = nb + (0,) * (max_len - len(nb))
    if pa != pb:
        return pa < pb
    return sa < sb


def version_gte(a: str, b: str) -> bool:
    na, _ = parse_version_tuple(a)
    nb, _ = parse_version_tuple(b)
    if not na or not nb:
        return False
    return not version_lt(a, b)


def match_cves(package: str, version: Optional[str]) -> List[CveRecord]:
    if not version:
        return []
    na, _ = parse_version_tuple(version)
    if not na:
        return []
    pkg = package.strip().lower()
    hits: List[CveRecord] = []
    for rec in VERIFIED_IOT_CVES:
        if rec.package != pkg:
            continue
        if version_lt(version, rec.affected_lt):
            if rec.affected_gte is None or version_gte(version, rec.affected_gte):
                hits.append(rec)
    return hits

from __future__ import annotations

import datetime
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional

from .models import CryptoEvidence, EpistemicStatus

CERT_EXTS = {".crt", ".cer", ".pem", ".der"}
KEY_EXTS = {".key", ".pem", ".p12", ".pfx"}

DEPRECATED_SIG_HASHES = ("md5", "sha1", "sha-1")
DEPRECATED_CIPHERS = ("rc4", "des", "3des", "des-ede3", "null", "export", "anon", "blowfish", "bf-cbc", "arcfour", "hmac-md5", "hmac-sha1", "diffie-hellman-group1-sha1")
DEPRECATED_TLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
PQC_ALGORITHMS = ("ml-kem", "kyber", "ml-dsa", "dilithium", "slh-dsa", "sphincs", "falcon", "xmss", "lms")
QUANTUM_VULNERABLE_ASYMMETRIC = ("rsa", "ecdsa", "ec", "dsa", "dh", "ed25519", "x25519")

ELF_CRYPTO_SYMBOLS = [
    (b"MD5_Init", "MD5", True, "openssl"),
    (b"SHA1_Init", "SHA-1", True, "openssl"),
    (b"DES_ecb_encrypt", "DES", True, "openssl"),
    (b"DES_ede3_cbc_encrypt", "3DES", True, "openssl"),
    (b"RC4_set_key", "RC4", True, "openssl"),
    (b"EVP_bf_cbc", "Blowfish", True, "openssl"),
    (b"mbedtls_md5_starts", "MD5", True, "mbedtls"),
    (b"mbedtls_sha1_starts", "SHA-1", True, "mbedtls"),
    (b"mbedtls_des_init", "DES", True, "mbedtls"),
    (b"wc_Des_SetKey", "DES", True, "wolfssl"),
    (b"wc_Des3_SetKey", "3DES", True, "wolfssl"),
    (b"wc_InitMd5", "MD5", True, "wolfssl"),
    (b"wc_InitSha", "SHA-1", True, "wolfssl"),
    (b"wc_Arc4SetKey", "RC4", True, "wolfssl"),
    (b"wc_AesGcmSetKey", "AES-GCM", False, "wolfssl"),
    (b"mbedtls_arc4_setup", "RC4", True, "mbedtls"),
    (b"mbedtls_des3_set3key_enc", "3DES", True, "mbedtls"),
    (b"mbedtls_gcm_init", "AES-GCM", False, "mbedtls"),
    (b"mbedtls_chachapoly_init", "ChaCha20-Poly1305", False, "mbedtls"),
    (b"EVP_aes_256_gcm", "AES-256-GCM", False, "openssl"),
    (b"EVP_sha256", "SHA-256", False, "openssl"),
    (b"EVP_chacha20_poly1305", "ChaCha20-Poly1305", False, "openssl"),
    (b"OQS_KEM_", "ML-KEM/PQC", False, "liboqs"),
]

_PEM_PREFIX = b"-----" + b"BEGIN "
_PEM_SUFFIX = b"PRIVATE " + b"KEY-----"
PRIVATE_KEY_HEADERS = tuple(
    _PEM_PREFIX + kind + _PEM_SUFFIX
    for kind in (b"", b"RSA ", b"EC ", b"OPENSSH ", b"DSA ", b"ENCRYPTED ")
)

MAX_BIN_BYTES = 16 * 1024 * 1024


def _parse_openssl_date(raw: str) -> Optional[datetime.datetime]:
    cleaned = " ".join(raw.strip().split())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            dt = datetime.datetime.strptime(cleaned, fmt)
            return dt.replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            continue
    return None


def _inspect_x509_cert(path: Path, rel: str) -> Optional[CryptoEvidence]:
    openssl = shutil.which("openssl")
    if not openssl:
        return CryptoEvidence(
            asset_type="certificate",
            name=path.name,
            path=rel,
            epistemic=EpistemicStatus.MANUAL_REVIEW_REQUIRED,
            details={"note": "openssl binary not installed for X.509 parsing"},
        )
    inform = "DER" if path.suffix.lower() == ".der" else "PEM"
    proc = subprocess.run(
        [openssl, "x509", "-in", str(path), "-inform", inform, "-noout", "-text", "-subject", "-issuer", "-dates"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    out = proc.stdout
    subj_m = re.search(r"^\s*subject=(.+)$", out, re.M)
    iss_m = re.search(r"^\s*issuer=(.+)$", out, re.M)
    not_after_m = re.search(r"^\s*notAfter=(.+)$", out, re.M)
    sig_m = re.search(r"Signature Algorithm:\s*([A-Za-z0-9_-]+)", out)
    pub_alg_m = re.search(r"Public Key Algorithm:\s*([A-Za-z0-9_-]+)", out)
    bits_m = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", out)

    subject = subj_m.group(1).strip() if subj_m else ""
    issuer = iss_m.group(1).strip() if iss_m else ""
    is_self_signed = bool(subject and issuer and subject == issuer)
    sig_alg = sig_m.group(1).strip() if sig_m else None
    pub_alg_raw = pub_alg_m.group(1).strip() if pub_alg_m else "unknown"
    key_bits = int(bits_m.group(1)) if bits_m else None

    alg_norm = "RSA" if "rsa" in pub_alg_raw.lower() else ("ECDSA" if "ec" in pub_alg_raw.lower() else pub_alg_raw)
    not_after_str = not_after_m.group(1).strip() if not_after_m else None
    is_expired = False
    if not_after_str:
        dt = _parse_openssl_date(not_after_str)
        if dt is not None and dt < datetime.datetime.now(datetime.timezone.utc):
            is_expired = True

    sig_low = (sig_alg or "").lower()
    is_deprecated = any(h in sig_low for h in DEPRECATED_SIG_HASHES)
    if alg_norm == "RSA" and key_bits is not None and key_bits < 2048:
        is_deprecated = True
    if alg_norm == "ECDSA" and key_bits is not None and key_bits < 256:
        is_deprecated = True

    alg_low = alg_norm.lower()
    pqc_ready = any(p in alg_low for p in PQC_ALGORITHMS)

    cn_m = re.search(r"CN\s*=\s*([^,/]+)", subject)
    cert_name = cn_m.group(1).strip() if cn_m else path.name

    return CryptoEvidence(
        asset_type="certificate",
        name=cert_name,
        path=rel,
        algorithm=alg_norm,
        key_bits=key_bits,
        signature_algorithm=sig_alg,
        not_after=not_after_str,
        is_expired=is_expired,
        is_self_signed=is_self_signed,
        is_deprecated=is_deprecated,
        pqc_ready=pqc_ready,
        epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
        details={
            "subject": subject,
            "issuer": issuer,
            "is_ca_trust_root": bool(
                is_self_signed
                and ("CA:TRUE" in out)
                and any(tok in rel.lower() for tok in ("ca-certificates", "ca-bundle", "cert.pem", "/certs/"))
            ),
        },
    )


def _inspect_protocol_config(path: Path, rel: str) -> List[CryptoEvidence]:
    findings: List[CryptoEvidence] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings

    fname = path.name.lower()
    # 1. TLS version directives (mosquitto, nginx, stunnel, uhttpd, openssl, lighttpd)
    tls_versions: List[str] = []
    for m in re.finditer(r"\b(SSLv[23]|TLSv1(?:\.[0-3])?|tlsv1(?:\.[0-3])?)\b", text, re.I):
        raw_v = m.group(1)
        low = raw_v.lower()
        if low in ("tlsv1", "tlsv1.0"):
            norm_v = "TLSv1.0"
        elif low == "tlsv1.1":
            norm_v = "TLSv1.1"
        elif low == "tlsv1.2":
            norm_v = "TLSv1.2"
        elif low == "tlsv1.3":
            norm_v = "TLSv1.3"
        elif low == "sslv2":
            norm_v = "SSLv2"
        elif low == "sslv3":
            norm_v = "SSLv3"
        else:
            norm_v = raw_v
        if norm_v not in tls_versions:
            tls_versions.append(norm_v)

    for tv in tls_versions:
        findings.append(
            CryptoEvidence(
                asset_type="protocol-config",
                name=f"{fname}:{tv}",
                path=rel,
                algorithm="TLS",
                protocol_version=tv,
                is_deprecated=tv in DEPRECATED_TLS,
                pqc_ready=False,
                provider_hint="openssl",
                epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
            )
        )

    # 2. SSH / TLS / WPA cipher & MAC lists
    weak_ciphers: List[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        low = s.lower()
        if any(k in low for k in ("cipher", "macs", "kexalgorithms", "ssl_ciphers", "tls_cipher")):
            for token in re.split(r"[\s,:;\"']+", low):
                if any(dc == token or dc in token for dc in DEPRECATED_CIPHERS):
                    if token and token not in weak_ciphers:
                        weak_ciphers.append(token)
    if weak_ciphers:
        proto = "SSH" if "ssh" in fname else "TLS"
        findings.append(
            CryptoEvidence(
                asset_type="protocol-config",
                name=f"{fname}:weak-ciphers",
                path=rel,
                algorithm=proto,
                cipher_suites=weak_ciphers,
                is_deprecated=True,
                pqc_ready=False,
                epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
            )
        )

    # 3. OpenWrt UCI crypto directives (uhttpd weak key bits, wireless WEP/TKIP)
    for line in text.splitlines():
        s_line = line.strip()
        if not s_line or s_line.startswith("#"):
            continue
        bits_m = re.match(r"^option\s+bits\s+['\"]?(\d+)['\"]?$", s_line, re.I)
        if bits_m:
            bits_val = int(bits_m.group(1))
            if bits_val < 2048:
                findings.append(
                    CryptoEvidence(
                        asset_type="protocol-config",
                        name=f"{fname}:weak-rsa-bits-{bits_val}",
                        path=rel,
                        algorithm="RSA",
                        key_bits=bits_val,
                        cipher_suites=[f"rsa-{bits_val}"],
                        is_deprecated=True,
                        pqc_ready=False,
                        epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                    )
                )
        enc_m = re.match(r"^option\s+encryption\s+['\"]?([^\s'\"]+)['\"]?$", s_line, re.I)
        if enc_m:
            enc_val = enc_m.group(1).lower()
            if any(w in enc_val for w in ("wep", "tkip")):
                findings.append(
                    CryptoEvidence(
                        asset_type="protocol-config",
                        name=f"{fname}:weak-wifi-{enc_val}",
                        path=rel,
                        algorithm="WPA/WEP",
                        cipher_suites=[enc_val],
                        is_deprecated=True,
                        pqc_ready=False,
                        epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                    )
                )

    return findings


def _scan_elf_crypto_symbols(path: Path, rel: str) -> List[CryptoEvidence]:
    items: List[CryptoEvidence] = []
    try:
        size = path.stat().st_size
        if size < 16 or size > MAX_BIN_BYTES:
            return items
        with open(path, "rb") as f:
            if f.read(4) != b"\x7fELF":
                return items
            f.seek(0)
            data = f.read(MAX_BIN_BYTES)
    except OSError:
        return items

    seen_algs = set()
    for sym, alg, deprecated, provider in ELF_CRYPTO_SYMBOLS:
        if sym in data and alg not in seen_algs:
            seen_algs.add(alg)
            pqc_ready: Optional[bool] = None
            if alg == "ML-KEM/PQC":
                pqc_ready = True
            elif any(a in alg.lower() for a in QUANTUM_VULNERABLE_ASYMMETRIC):
                pqc_ready = False
            items.append(
                CryptoEvidence(
                    asset_type="algorithm-symbol",
                    name=alg,
                    path=rel,
                    algorithm=alg,
                    is_deprecated=deprecated,
                    pqc_ready=pqc_ready,
                    provider_hint=provider,
                    epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                    details={"symbol": sym.decode("ascii")},
                )
            )
    return items


def extract_crypto_evidence(root_dir: Path) -> List[CryptoEvidence]:
    """Extract X.509 certificates, hardcoded private keys, protocol configs, and ELF crypto primitives."""
    assets: List[CryptoEvidence] = []

    config_names = {
        "sshd_config",
        "ssh_config",
        "nginx.conf",
        "mosquitto.conf",
        "uhttpd",
        "wireless",
        "stunnel.conf",
        "hostapd.conf",
        "wpa_supplicant.conf",
        "openssl.cnf",
        "lighttpd.conf",
    }

    for dirpath, _dirnames, filenames in os.walk(root_dir, followlinks=False):
        dp = Path(dirpath)
        for fname in filenames:
            fpath = dp / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = str(fpath.relative_to(root_dir)).replace(os.sep, "/")
            ext = fpath.suffix.lower()
            fname_low = fname.lower()

            if ext in CERT_EXTS or ext in KEY_EXTS:
                try:
                    raw = fpath.read_bytes()
                except OSError:
                    continue
                if any(hdr in raw for hdr in PRIVATE_KEY_HEADERS):
                    alg = "RSA" if b"RSA PRIVATE KEY" in raw else ("ECDSA" if b"EC PRIVATE KEY" in raw else "PRIVATE-KEY")
                    assets.append(
                        CryptoEvidence(
                            asset_type="private-key",
                            name=fname,
                            path=rel,
                            algorithm=alg,
                            is_deprecated=True,
                            pqc_ready=False,
                            epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                            details={"hardcoded_private_key": True},
                        )
                    )
                if b"-----BEGIN CERTIFICATE-----" in raw or ext == ".der":
                    cert = _inspect_x509_cert(fpath, rel)
                    if cert:
                        assets.append(cert)
            elif fname_low in config_names or fname_low.endswith((".conf", ".cfg")) and any(
                k in rel.lower() for k in ("ssl", "tls", "ssh", "mosquitto", "nginx", "uhttpd", "hostapd", "wpa")
            ):
                assets.extend(_inspect_protocol_config(fpath, rel))
            else:
                assets.extend(_scan_elf_crypto_symbols(fpath, rel))

    return assets

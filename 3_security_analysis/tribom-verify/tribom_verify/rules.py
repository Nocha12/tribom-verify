from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .cve_db import match_cves, version_lt
from .models import (
    AIModelEvidence,
    BomDomain,
    CompliancePosture,
    CryptoEvidence,
    DeclaredAIModel,
    DeclaredBOM,
    DeclaredCrypto,
    DeclaredSoftware,
    DeviceEvidence,
    EpistemicStatus,
    Finding,
    Severity,
    SoftwareEvidence,
)

# Minimum library versions supporting modern TLS / PQC features (for Cross-BOM X1)
TLS13_MIN_VERSIONS: Dict[str, str] = {
    "openssl": "1.1.1",
    "mbedtls": "3.0.0",
    "wolfssl": "3.15.0",
}

PQC_MIN_VERSIONS: Dict[str, str] = {
    "openssl": "3.5.0",
    "wolfssl": "5.6.0",
}

# Approximate ONNX Runtime minimum versions for opset support (for Cross-BOM X2)
ONNX_OPSET_MIN_ORT: List[Tuple[int, str]] = [
    (21, "1.18.0"),
    (20, "1.17.0"),
    (19, "1.15.0"),
    (18, "1.14.0"),
    (17, "1.12.0"),
]

CRYPTO_LIBRARY_NAMES = {"openssl", "mbedtls", "wolfssl", "libgcrypt", "libsodium", "boringssl", "liboqs"}


def _norm_license(raw: str) -> str:
    s = raw.strip().upper()
    s = re.sub(r"\s+", " ", s)
    # Normalize common GPL/Apache/MIT shorthand equivalents
    aliases = {
        "GPL-2.0": "GPL-2.0-ONLY",
        "GPLV2": "GPL-2.0-ONLY",
        "GPL-3.0": "GPL-3.0-ONLY",
        "GPLV3": "GPL-3.0-ONLY",
        "APACHE 2.0": "APACHE-2.0",
        "APACHE-2": "APACHE-2.0",
        "MIT LICENSE": "MIT",
        "OPENSSL LICENSE": "OPENSSL",
    }
    return aliases.get(s, s)


def _licenses_compatible(declared: List[str], observed: str) -> bool:
    obs_norm = _norm_license(observed)
    obs_tokens = {t.strip() for t in re.split(r"\b(?:OR|AND)\b", obs_norm) if t.strip()}
    for d in declared:
        d_norm = _norm_license(d)
        if d_norm == obs_norm:
            return True
        d_tokens = {t.strip() for t in re.split(r"\b(?:OR|AND)\b", d_norm) if t.strip()}
        if d_tokens & obs_tokens:
            return True
    return False


def _versions_match(declared: Optional[str], observed: Optional[str]) -> bool:
    if not declared or not observed:
        return True
    d = declared.strip().lower()
    o = observed.strip().lower()
    if d == o:
        return True
    # Allow minor/SONAME prefix match if observed is only major SONAME like "3" vs "3.3.2"
    if "." not in o and d.startswith(o + "."):
        return True
    return False


def run_sbom_rules(evidence: DeviceEvidence, bom: DeclaredBOM) -> List[Finding]:
    findings: List[Finding] = []
    decl_by_name: Dict[str, DeclaredSoftware] = {s.name: s for s in bom.software}
    obs_by_name: Dict[str, SoftwareEvidence] = {s.name: s for s in evidence.software}

    # S1: Missing software component (present in device, absent from SBOM)
    for name, obs in obs_by_name.items():
        if name not in decl_by_name:
            findings.append(
                Finding(
                    rule_id="S1",
                    domain=BomDomain.SBOM,
                    severity=Severity.HIGH if obs.epistemic == EpistemicStatus.AUTOMATED_CONFIRMED else Severity.MEDIUM,
                    epistemic=obs.epistemic,
                    title=f"Missing software component in SBOM: {name}",
                    description=f"Device evidence ({obs.source}) detected '{name}' (version {obs.version or 'unknown'}), which is absent from the declared SBOM.",
                    component=name,
                    evidence_paths=[obs.path],
                    declared_value=None,
                    observed_value=obs.version or "present",
                    remediation=f"Add '{name}' (version {obs.version or 'observed'}) with purl and SPDX license to the SBOM.",
                    standards=["NTIA-Minimum-Elements", "EU-CRA-Annex-I", "NIST-SP-800-218"],
                )
            )

    # S2: Phantom / over-declared software component (in SBOM, absent from device)
    if evidence.unpack_status == EpistemicStatus.AUTOMATED_CONFIRMED:
        for name, decl in decl_by_name.items():
            if name not in obs_by_name:
                findings.append(
                    Finding(
                        rule_id="S2",
                        domain=BomDomain.SBOM,
                        severity=Severity.MEDIUM,
                        epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                        title=f"Phantom software component in SBOM: {name}",
                        description=f"SBOM declares '{name}' ({decl.version or 'unversioned'}), but no matching package database entry, shared library, or binary signature was found on the device.",
                        component=name,
                        evidence_paths=bom.source_paths,
                        declared_value=decl.version or "declared",
                        observed_value="absent",
                        remediation=f"Remove stale/phantom component '{name}' or provide build/static-linking provenance if embedded in a stripped binary.",
                        standards=["NTIA-Minimum-Elements", "JBomAudit-N-Class"],
                    )
                )

    # S3 & S4: Version mismatch & License missing/inconsistent
    for name, obs in obs_by_name.items():
        decl = decl_by_name.get(name)
        if not decl:
            continue
        if decl.version and obs.version and not _versions_match(decl.version, obs.version):
            findings.append(
                Finding(
                    rule_id="S3",
                    domain=BomDomain.SBOM,
                    severity=Severity.HIGH,
                    epistemic=obs.epistemic,
                    title=f"Software version mismatch for {name}",
                    description=f"SBOM declares '{name}' version '{decl.version}', whereas device evidence ({obs.source}) reports '{obs.version}'.",
                    component=name,
                    evidence_paths=[obs.path],
                    declared_value=decl.version,
                    observed_value=obs.version,
                    remediation=f"Update SBOM version for '{name}' to '{obs.version}' and re-run vulnerability triage.",
                    standards=["NTIA-Minimum-Elements", "EU-CRA-Annex-I"],
                )
            )
        if not decl.licenses:
            findings.append(
                Finding(
                    rule_id="S4",
                    domain=BomDomain.SBOM,
                    severity=Severity.LOW,
                    epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                    title=f"Missing license metadata in SBOM for {name}",
                    description=f"SBOM omits SPDX/license information for '{name}' (device evidence observed: {obs.license or 'none'}).",
                    component=name,
                    evidence_paths=[obs.path],
                    declared_value="missing",
                    observed_value=obs.license or "unobserved",
                    remediation=f"Declare valid SPDX license expression for '{name}'.",
                    standards=["SPDX-3.0", "Linux-Foundation-License-Compliance"],
                )
            )
        elif obs.license and not _licenses_compatible(decl.licenses, obs.license):
            findings.append(
                Finding(
                    rule_id="S4",
                    domain=BomDomain.SBOM,
                    severity=Severity.MEDIUM,
                    epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                    title=f"License mismatch for {name}",
                    description=f"SBOM declares license {decl.licenses} for '{name}', contradicting device package/LICENSE evidence '{obs.license}'.",
                    component=name,
                    evidence_paths=[obs.path],
                    declared_value=", ".join(decl.licenses),
                    observed_value=obs.license,
                    remediation=f"Reconcile license declaration for '{name}' with upstream '{obs.license}'.",
                    standards=["SPDX-3.0", "Linux-Foundation-License-Compliance"],
                )
            )

    # S5: Known vulnerable component (check ACTUAL observed versions first, plus declared if unobserved)
    checked_pairs: Set[Tuple[str, str]] = set()
    for obs in evidence.software:
        if not obs.version:
            continue
        pair = (obs.name, obs.version)
        if pair in checked_pairs:
            continue
        checked_pairs.add(pair)
        raw_ver = str(obs.details.get("raw_version") or "")
        is_distro_backport = (
            obs.source == "dpkg"
            and bool(re.search(r"(?:deb\d+u\d+|ubuntu\d+|\+deb|~deb|esm\d*)", raw_ver, re.I))
        ) or (
            obs.source == "apk"
            and bool(re.search(r"-r[1-9]\d*$", raw_ver, re.I))
        ) or (
            obs.source == "opkg"
            and bool(re.search(r"-(?:r[1-9]\d*|[2-9]|\d{2,})$", raw_ver, re.I))
        )
        for cve in match_cves(obs.name, obs.version):
            sev = Severity.CRITICAL if cve.severity == "CRITICAL" else (Severity.HIGH if cve.severity == "HIGH" else Severity.MEDIUM)
            needs_manual = is_distro_backport or bool(cve.precondition)
            ep_status = EpistemicStatus.MANUAL_REVIEW_REQUIRED if needs_manual else obs.epistemic
            notes: List[str] = []
            if is_distro_backport:
                notes.append(f"Distro revision '{raw_ver}' may contain backported security fixes; confirm against {obs.source} security tracker.")
            if cve.precondition:
                notes.append(f"Conditional applicability ({cve.precondition}); verify build flags/runtime config.")
            backport_note = (" " + " ".join(notes)) if notes else ""
            findings.append(
                Finding(
                    rule_id="S5",
                    domain=BomDomain.SBOM,
                    severity=sev,
                    epistemic=ep_status,
                    title=f"Vulnerable component {obs.name}@{obs.version} ({cve.cve_id})",
                    description=f"Observed '{obs.name}' version {obs.version} is affected by {cve.cve_id}: {cve.summary} (fixed in >= {cve.affected_lt}).{backport_note}",
                    component=obs.name,
                    evidence_paths=[obs.path],
                    declared_value=decl_by_name[obs.name].version if obs.name in decl_by_name else "undeclared",
                    observed_value=f"{raw_ver or obs.version} ({cve.cve_id})",
                    remediation=f"Upgrade '{obs.name}' to version >= {cve.affected_lt} or confirm distro backport patch status.",
                    standards=["FDA-524B", "EU-CRA-Annex-I", "NIST-SP-800-218"],
                )
            )

    return findings


def _crypto_matches_declared(obs: CryptoEvidence, decl: DeclaredCrypto) -> bool:
    if obs.asset_type == "certificate" and decl.asset_type == "certificate":
        if obs.name.lower() == decl.name.lower() or obs.name.lower() in decl.name.lower():
            return True
    if obs.asset_type == "protocol-config" and decl.asset_type == "protocol":
        if obs.protocol_version and decl.protocol_version:
            if obs.protocol_version.lower() == decl.protocol_version.lower():
                return True
    if obs.asset_type == "algorithm-symbol" and decl.asset_type == "algorithm":
        if obs.algorithm and decl.algorithm and obs.algorithm.lower() == decl.algorithm.lower():
            return True
    if obs.name.lower() == decl.name.lower():
        return True
    return False


def run_cbom_rules(evidence: DeviceEvidence, bom: DeclaredBOM) -> List[Finding]:
    findings: List[Finding] = []

    # C1: Undeclared cryptographic asset
    for obs in evidence.crypto_assets:
        matched = any(_crypto_matches_declared(obs, d) for d in bom.crypto_assets)
        if not matched:
            findings.append(
                Finding(
                    rule_id="C1",
                    domain=BomDomain.CBOM,
                    severity=Severity.HIGH if obs.asset_type in ("certificate", "private-key") else Severity.MEDIUM,
                    epistemic=obs.epistemic,
                    title=f"Undeclared cryptographic asset: {obs.name} ({obs.asset_type})",
                    description=f"Device contains cryptographic asset '{obs.name}' ({obs.asset_type}, algorithm={obs.algorithm or obs.protocol_version}) at '{obs.path}' not listed in CBOM.",
                    component=obs.name,
                    evidence_paths=[obs.path],
                    declared_value=None,
                    observed_value=obs.protocol_version or obs.algorithm or obs.asset_type,
                    remediation=f"Inventory '{obs.name}' in CycloneDX 1.6 cryptoProperties.",
                    standards=["CycloneDX-1.6-CBOM", "OMB-M-23-02", "NIST-IR-8547"],
                )
            )

    # C2: Deprecated cryptographic primitive or protocol
    for obs in evidence.crypto_assets:
        if obs.asset_type == "protocol-config" and obs.is_deprecated:
            detail = obs.protocol_version or ", ".join(obs.cipher_suites)
            findings.append(
                Finding(
                    rule_id="C2",
                    domain=BomDomain.CBOM,
                    severity=Severity.HIGH,
                    epistemic=obs.epistemic,
                    title=f"Deprecated cryptographic protocol/cipher in {obs.path}",
                    description=f"Configuration '{obs.path}' enables deprecated protocol or cipher suite: {detail}.",
                    component=obs.name,
                    evidence_paths=[obs.path],
                    declared_value=None,
                    observed_value=detail,
                    remediation="Disable SSLv2/SSLv3/TLSv1.0/TLSv1.1 and weak ciphers (RC4/DES/3DES/MD5/SHA-1); enforce TLSv1.2+ with AEAD.",
                    standards=["NIST-SP-800-52r2", "CycloneDX-1.6-CBOM"],
                )
            )
        elif obs.asset_type == "algorithm-symbol" and obs.is_deprecated:
            findings.append(
                Finding(
                    rule_id="C2",
                    domain=BomDomain.CBOM,
                    severity=Severity.MEDIUM,
                    epistemic=obs.epistemic,
                    title=f"Deprecated crypto primitive symbol ({obs.algorithm}) in {obs.path}",
                    description=f"ELF binary '{obs.path}' references deprecated cryptographic primitive symbol '{obs.details.get('symbol')}' ({obs.algorithm}).",
                    component=obs.algorithm or obs.name,
                    evidence_paths=[obs.path],
                    declared_value=None,
                    observed_value=obs.algorithm,
                    remediation=f"Migrate away from {obs.algorithm} to SHA-256/SHA-3 or AES-GCM/ChaCha20-Poly1305.",
                    standards=["NIST-SP-800-131A", "CycloneDX-1.6-CBOM"],
                )
            )
        elif obs.asset_type == "certificate" and obs.signature_algorithm and any(
            h in obs.signature_algorithm.lower() for h in ("md5", "sha1", "sha-1")
        ):
            findings.append(
                Finding(
                    rule_id="C2",
                    domain=BomDomain.CBOM,
                    severity=Severity.HIGH,
                    epistemic=obs.epistemic,
                    title=f"Deprecated certificate signature hash ({obs.signature_algorithm}) on {obs.name}",
                    description=f"Certificate '{obs.path}' is signed with deprecated hash algorithm '{obs.signature_algorithm}'.",
                    component=obs.name,
                    evidence_paths=[obs.path],
                    declared_value=None,
                    observed_value=obs.signature_algorithm,
                    remediation="Re-issue device certificate with SHA-256 or SHA-384 signature.",
                    standards=["NIST-SP-800-131A", "CycloneDX-1.6-CBOM"],
                )
            )

    # C3: Weak key size or non-PQC-ready asymmetric key (NIST IR 8547)
    for obs in evidence.crypto_assets:
        if obs.asset_type == "certificate":
            if obs.algorithm == "RSA" and obs.key_bits is not None and obs.key_bits < 2048:
                findings.append(
                    Finding(
                        rule_id="C3",
                        domain=BomDomain.CBOM,
                        severity=Severity.CRITICAL,
                        epistemic=obs.epistemic,
                        title=f"Weak RSA key size ({obs.key_bits}-bit) in {obs.path}",
                        description=f"Certificate '{obs.path}' uses {obs.key_bits}-bit RSA key, below the 2048-bit NIST minimum.",
                        component=obs.name,
                        evidence_paths=[obs.path],
                        declared_value=None,
                        observed_value=f"RSA-{obs.key_bits}",
                        remediation="Rotate to >= 2048-bit RSA or P-256/P-384 ECDSA and plan NIST IR 8547 PQC migration.",
                        standards=["NIST-SP-800-131A", "NIST-IR-8547"],
                    )
                )
            elif obs.algorithm == "ECDSA" and obs.key_bits is not None and obs.key_bits < 256:
                findings.append(
                    Finding(
                        rule_id="C3",
                        domain=BomDomain.CBOM,
                        severity=Severity.HIGH,
                        epistemic=obs.epistemic,
                        title=f"Weak ECDSA key size ({obs.key_bits}-bit) in {obs.path}",
                        description=f"Certificate '{obs.path}' uses {obs.key_bits}-bit EC key, below P-256 minimum.",
                        component=obs.name,
                        evidence_paths=[obs.path],
                        declared_value=None,
                        observed_value=f"ECDSA-{obs.key_bits}",
                        remediation="Rotate to ECDSA P-256/P-384 or ML-DSA.",
                        standards=["NIST-SP-800-131A", "NIST-IR-8547"],
                    )
                )
            elif obs.pqc_ready is False:
                findings.append(
                    Finding(
                        rule_id="C3",
                        domain=BomDomain.CBOM,
                        severity=Severity.INFO,
                        epistemic=obs.epistemic,
                        title=f"Non-PQC-ready asymmetric certificate ({obs.algorithm}-{obs.key_bits or '?'})",
                        description=f"Certificate '{obs.path}' uses quantum-vulnerable {obs.algorithm}; track under NIST IR 8547 / OMB M-23-02 PQC migration inventory.",
                        component=obs.name,
                        evidence_paths=[obs.path],
                        declared_value=None,
                        observed_value=f"{obs.algorithm}-{obs.key_bits or 'unknown'}",
                        remediation="Record PQC migration target (ML-KEM / ML-DSA) per NIST IR 8547.",
                        standards=["NIST-IR-8547", "OMB-M-23-02"],
                    )
                )

    # C4: Certificate lifecycle / trust flaw (expired, self-signed, hardcoded private key)
    for obs in evidence.crypto_assets:
        if obs.asset_type == "private-key":
            findings.append(
                Finding(
                    rule_id="C4",
                    domain=BomDomain.CBOM,
                    severity=Severity.CRITICAL,
                    epistemic=obs.epistemic,
                    title=f"Hardcoded private key embedded in firmware: {obs.path}",
                    description=f"Unencrypted/embedded private key '{obs.path}' ({obs.algorithm}) found directly inside device filesystem.",
                    component=obs.name,
                    evidence_paths=[obs.path],
                    declared_value=None,
                    observed_value="embedded-private-key",
                    remediation="Remove static private keys from firmware images; provision per-device keys via TPM/TEE/SE.",
                    standards=["EU-CRA-Annex-I", "NIST-IR-8425", "OWASP-IoT-Top10"],
                )
            )
        elif obs.asset_type == "certificate":
            if obs.is_expired:
                findings.append(
                    Finding(
                        rule_id="C4",
                        domain=BomDomain.CBOM,
                        severity=Severity.HIGH,
                        epistemic=obs.epistemic,
                        title=f"Expired X.509 certificate: {obs.path}",
                        description=f"Certificate '{obs.path}' (CN={obs.name}) expired on {obs.not_after}.",
                        component=obs.name,
                        evidence_paths=[obs.path],
                        declared_value="valid",
                        observed_value=f"expired ({obs.not_after})",
                        remediation="Replace expired certificate and enable automated renewal.",
                        standards=["CycloneDX-1.6-CBOM", "NIST-IR-8425"],
                    )
                )
            if obs.is_self_signed and not obs.details.get('is_ca_trust_root'):
                findings.append(
                    Finding(
                        rule_id="C4",
                        domain=BomDomain.CBOM,
                        severity=Severity.MEDIUM,
                        epistemic=obs.epistemic,
                        title=f"Self-signed X.509 certificate: {obs.path}",
                        description=f"Certificate '{obs.path}' has identical subject and issuer ({obs.details.get('subject', '')}).",
                        component=obs.name,
                        evidence_paths=[obs.path],
                        declared_value=None,
                        observed_value="self-signed",
                        remediation="Issue device certificates from a managed PKI CA rather than self-signing.",
                        standards=["CycloneDX-1.6-CBOM", "NIST-IR-8425"],
                    )
                )

    # C5: Phantom / contradicted CBOM declaration
    if evidence.unpack_status == EpistemicStatus.AUTOMATED_CONFIRMED:
        obs_tls_versions = {a.protocol_version.lower() for a in evidence.crypto_assets if a.protocol_version}
        for decl in bom.crypto_assets:
            if decl.asset_type == "protocol" and decl.protocol_version:
                if obs_tls_versions and decl.protocol_version.lower() not in obs_tls_versions:
                    findings.append(
                        Finding(
                            rule_id="C5",
                            domain=BomDomain.CBOM,
                            severity=Severity.HIGH,
                            epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                            title=f"Contradicted CBOM protocol claim: {decl.protocol_version}",
                            description=f"CBOM claims protocol '{decl.protocol_version}', but device configs specify {sorted(obs_tls_versions)}.",
                            component=decl.name,
                            evidence_paths=[a.path for a in evidence.crypto_assets if a.protocol_version],
                            declared_value=decl.protocol_version,
                            observed_value=", ".join(sorted(obs_tls_versions)),
                            remediation=f"Align device TLS configuration and CBOM protocol declaration ({decl.protocol_version}).",
                            standards=["CycloneDX-1.6-CBOM", "OMB-M-23-02"],
                        )
                    )
            elif decl.asset_type == "certificate":
                if not any(_crypto_matches_declared(obs, decl) for obs in evidence.crypto_assets):
                    findings.append(
                        Finding(
                            rule_id="C5",
                            domain=BomDomain.CBOM,
                            severity=Severity.MEDIUM,
                            epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                            title=f"Phantom CBOM certificate claim: {decl.name}",
                            description=f"CBOM declares certificate '{decl.name}', which was not found on the device filesystem.",
                            component=decl.name,
                            evidence_paths=bom.source_paths,
                            declared_value=decl.name,
                            observed_value="absent",
                            remediation="Remove absent certificate from CBOM or verify runtime-provisioned keystore path.",
                            standards=["CycloneDX-1.6-CBOM"],
                        )
                    )

    return findings


def _format_compatible(obs: AIModelEvidence, decl: DeclaredAIModel) -> bool:
    obs_ext = Path(obs.name).suffix.lower()
    obs_fmt = (obs.model_format or "").lower()
    d_ext = Path(decl.name).suffix.lower()
    d_fmt = (decl.model_format or "").lower()
    if d_ext and obs_ext and d_ext != obs_ext:
        return False
    if d_fmt and obs_fmt and d_fmt != obs_fmt:
        return False
    return True


def _match_ai_model(obs: AIModelEvidence, decls: List[DeclaredAIModel]) -> Optional[DeclaredAIModel]:
    for d in decls:
        if d.sha256 and d.sha256.lower() == obs.sha256.lower() and _format_compatible(obs, d):
            return d
    for d in decls:
        if (d.name.lower() == obs.name.lower() or obs.path.lower().endswith("/" + d.name.lower())) and _format_compatible(obs, d):
            return d
    for d in decls:
        if Path(d.name).stem.lower() == Path(obs.name).stem.lower() and _format_compatible(obs, d):
            return d
    return None


def run_aibom_rules(evidence: DeviceEvidence, bom: DeclaredBOM) -> List[Finding]:
    findings: List[Finding] = []
    matched_decls: Set[str] = set()

    # A1: Shadow / undeclared AI model on device
    for obs in evidence.ai_models:
        decl = _match_ai_model(obs, bom.ai_models)
        if not decl:
            findings.append(
                Finding(
                    rule_id="A1",
                    domain=BomDomain.AIBOM,
                    severity=Severity.HIGH,
                    epistemic=obs.epistemic,
                    title=f"Shadow / undeclared on-device AI model: {obs.name}",
                    description=f"Device ships AI model '{obs.path}' (format={obs.model_format}, sha256={obs.sha256[:12]}...) absent from the declared AI-BOM.",
                    component=obs.name,
                    evidence_paths=[obs.path],
                    declared_value=None,
                    observed_value=f"{obs.model_format} ({obs.sha256[:12]})",
                    remediation=f"Declare '{obs.name}' in CycloneDX ML-BOM / SPDX AI Profile with SHA-256, architecture, license, and dataset provenance.",
                    standards=["CycloneDX-1.6-MLBOM", "SPDX-3.0-AI", "EU-AI-Act-Annex-IV"],
                )
            )
        else:
            matched_decls.add(decl.bom_ref or decl.name)
            # A3: Provenance / integrity / opset mismatch
            if decl.sha256 and decl.sha256.lower() != obs.sha256.lower():
                findings.append(
                    Finding(
                        rule_id="A3",
                        domain=BomDomain.AIBOM,
                        severity=Severity.CRITICAL,
                        epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                        title=f"AI model SHA-256 hash mismatch for {obs.name}",
                        description=f"Declared SHA-256 ({decl.sha256[:16]}...) does not match actual binary hash ({obs.sha256[:16]}...) of '{obs.path}'.",
                        component=obs.name,
                        evidence_paths=[obs.path],
                        declared_value=decl.sha256,
                        observed_value=obs.sha256,
                        remediation="Investigate potential model tampering or drift; re-verify build provenance and update AI-BOM hash.",
                        standards=["CycloneDX-1.6-MLBOM", "EU-AI-Act-Annex-IV"],
                    )
                )
            if decl.opset_version is not None and obs.opset_version is not None and decl.opset_version != obs.opset_version:
                findings.append(
                    Finding(
                        rule_id="A3",
                        domain=BomDomain.AIBOM,
                        severity=Severity.MEDIUM,
                        epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                        title=f"ONNX opset mismatch for {obs.name}",
                        description=f"AI-BOM declares opset {decl.opset_version}, but binary header of '{obs.path}' specifies opset {obs.opset_version}.",
                        component=obs.name,
                        evidence_paths=[obs.path],
                        declared_value=str(decl.opset_version),
                        observed_value=str(obs.opset_version),
                        remediation="Correct AI-BOM opset version to match the deployed ONNX graph.",
                        standards=["CycloneDX-1.6-MLBOM"],
                    )
                )

        # A4: Unsafe model serialization / backdoor opcodes
        if obs.unsafe_opcodes:
            findings.append(
                Finding(
                    rule_id="A4",
                    domain=BomDomain.AIBOM,
                    severity=Severity.CRITICAL,
                    epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                    title=f"Unsafe code-execution pickle opcodes in AI model {obs.name}",
                    description=f"Model '{obs.path}' uses Python pickle serialization containing dangerous opcodes: {', '.join(obs.unsafe_opcodes)}.",
                    component=obs.name,
                    evidence_paths=[obs.path],
                    declared_value=None,
                    observed_value=", ".join(obs.unsafe_opcodes),
                    remediation="Convert model to safe tensor serialization format (Safetensors, ONNX, TFLite, or GGUF).",
                    standards=["OWASP-ML-Top10", "CycloneDX-1.6-MLBOM"],
                )
            )

    # A2: Missing required AI-BOM metadata + Cloud-API unverifiable handling
    for decl in bom.ai_models:
        if decl.deployment_mode == "cloud-api":
            findings.append(
                Finding(
                    rule_id="A3",
                    domain=BomDomain.AIBOM,
                    severity=Severity.INFO,
                    epistemic=EpistemicStatus.UNVERIFIABLE,
                    title=f"Cloud-hosted AI model cannot be verified from device artifact: {decl.name}",
                    description=f"AI-BOM declares '{decl.name}' as cloud-api; weights and provenance reside off-device and remain unverifiable via firmware inspection alone.",
                    component=decl.name,
                    evidence_paths=bom.source_paths,
                    declared_value="cloud-api",
                    observed_value="off-device",
                    remediation="Request signed cloud attestation or SLSA provenance from the model service operator.",
                    standards=["EU-AI-Act-Annex-IV", "CycloneDX-1.6-MLBOM"],
                )
            )
            continue

        missing_fields: List[str] = []
        if not decl.sha256:
            missing_fields.append("sha256")
        if not decl.architecture:
            missing_fields.append("architecture")
        if not decl.licenses:
            missing_fields.append("license")
        if not decl.datasets:
            missing_fields.append("datasets")
        if missing_fields:
            findings.append(
                Finding(
                    rule_id="A2",
                    domain=BomDomain.AIBOM,
                    severity=Severity.MEDIUM,
                    epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                    title=f"Incomplete AI-BOM metadata for {decl.name}",
                    description=f"Declared AI model '{decl.name}' is missing required transparency fields: {', '.join(missing_fields)}.",
                    component=decl.name,
                    evidence_paths=bom.source_paths,
                    declared_value="missing: " + ", ".join(missing_fields),
                    observed_value=None,
                    remediation="Populate CycloneDX modelCard (architectureFamily, datasets), hashes (SHA-256), and licenses.",
                    standards=["CycloneDX-1.6-MLBOM", "SPDX-3.0-AI", "EU-AI-Act-Annex-IV"],
                )
            )

    return findings


def run_cross_bom_rules(evidence: DeviceEvidence, bom: DeclaredBOM) -> Tuple[List[Finding], CompliancePosture]:
    """Cross-BOM Consistency Verification (X1: SBOM<->CBOM, X2: SBOM<->AI-BOM, X3: CBOM<->AI-BOM, X4: Compliance)."""
    findings: List[Finding] = []
    obs_sw = {s.name: s for s in evidence.software}
    decl_sw = {s.name: s for s in bom.software}
    decl_sw_by_ref = {(s.bom_ref or s.name): s for s in bom.software}
    decl_crypto_by_ref = {(c.bom_ref or c.name): c for c in bom.crypto_assets}

    # --- X1: SBOM <-> CBOM Crypto-Provider Consistency ---
    for c in bom.crypto_assets:
        # Resolve provider library in SBOM & device
        prov_sw: Optional[DeclaredSoftware] = None
        if c.provider_ref:
            prov_sw = decl_sw_by_ref.get(c.provider_ref) or decl_sw.get(c.provider_ref.lower())
            if not prov_sw:
                findings.append(
                    Finding(
                        rule_id="X1",
                        domain=BomDomain.CROSS_BOM,
                        severity=Severity.HIGH,
                        epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                        title=f"CBOM asset '{c.name}' references absent SBOM provider '{c.provider_ref}'",
                        description=f"CBOM links cryptographic asset '{c.name}' to provider '{c.provider_ref}', which is missing from the SBOM.",
                        component=c.name,
                        evidence_paths=bom.source_paths,
                        declared_value=c.provider_ref,
                        observed_value="missing-in-sbom",
                        remediation=f"Add cryptographic library '{c.provider_ref}' to the SBOM and link via dependencies.",
                        standards=["CycloneDX-1.6-CBOM", "SafeIoT-Cross-BOM"],
                    )
                )
                continue

        # Check TLS 1.3 capability against actual & declared crypto library version
        if c.protocol_version and c.protocol_version.lower() == "tlsv1.3":
            candidate_libs = [prov_sw.name] if prov_sw else [k for k in TLS13_MIN_VERSIONS if k in obs_sw or k in decl_sw]
            for lib in candidate_libs:
                min_ver = TLS13_MIN_VERSIONS.get(lib)
                actual_ver = obs_sw[lib].version if lib in obs_sw and obs_sw[lib].version else (decl_sw[lib].version if lib in decl_sw else None)
                if min_ver and actual_ver and version_lt(actual_ver, min_ver):
                    findings.append(
                        Finding(
                            rule_id="X1",
                            domain=BomDomain.CROSS_BOM,
                            severity=Severity.CRITICAL,
                            epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                            title=f"SBOM<->CBOM contradiction: {c.protocol_version} impossible with {lib}@{actual_ver}",
                            description=f"CBOM claims {c.protocol_version}, but SBOM/device ships {lib} {actual_ver}, which lacks TLS 1.3 support (requires >= {min_ver}).",
                            component=f"{c.name} <-> {lib}",
                            evidence_paths=[obs_sw[lib].path] if lib in obs_sw else bom.source_paths,
                            declared_value=f"TLSv1.3 via {lib}",
                            observed_value=f"{lib}@{actual_ver} (< {min_ver})",
                            remediation=f"Upgrade {lib} to >= {min_ver} or correct the CBOM TLS version claim.",
                            standards=["CycloneDX-1.6-CBOM", "NIST-SP-800-52r2", "SafeIoT-Cross-BOM"],
                        )
                    )

        # Check PQC-ready claim against crypto library version
        if c.pqc_ready is True:
            candidate_libs = [prov_sw.name] if prov_sw else [k for k in PQC_MIN_VERSIONS if k in obs_sw or k in decl_sw]
            has_oqs = "liboqs" in obs_sw or "liboqs" in decl_sw
            if not has_oqs:
                for lib in candidate_libs:
                    min_ver = PQC_MIN_VERSIONS.get(lib)
                    actual_ver = obs_sw[lib].version if lib in obs_sw and obs_sw[lib].version else (decl_sw[lib].version if lib in decl_sw else None)
                    if min_ver and actual_ver and version_lt(actual_ver, min_ver):
                        findings.append(
                            Finding(
                                rule_id="X1",
                                domain=BomDomain.CROSS_BOM,
                                severity=Severity.HIGH,
                                epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                                title=f"SBOM<->CBOM PQC contradiction: {c.name} claims PQC on {lib}@{actual_ver}",
                                description=f"CBOM marks '{c.name}' as PQC-ready, but device ships {lib} {actual_ver} without liboqs or native PQC support (>= {min_ver}).",
                                component=f"{c.name} <-> {lib}",
                                evidence_paths=[obs_sw[lib].path] if lib in obs_sw else bom.source_paths,
                                declared_value="pqc_ready=true",
                                observed_value=f"{lib}@{actual_ver} (no PQC provider)",
                                remediation="Upgrade to PQC-capable provider (OpenSSL >= 3.5 / liboqs) or remove false PQC claim.",
                                standards=["NIST-IR-8547", "OMB-M-23-02", "SafeIoT-Cross-BOM"],
                            )
                        )

    # Reverse X1: Device ships major crypto library in SBOM/firmware, yet CBOM is completely empty
    present_crypto_libs = [lib for lib in CRYPTO_LIBRARY_NAMES if lib in obs_sw or lib in decl_sw]
    if present_crypto_libs and not bom.crypto_assets:
        findings.append(
            Finding(
                rule_id="X1",
                domain=BomDomain.CROSS_BOM,
                severity=Severity.HIGH,
                epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                title=f"SBOM<->CBOM gap: crypto library ({', '.join(sorted(present_crypto_libs))}) present with empty CBOM",
                description=f"Device/SBOM includes cryptographic library {', '.join(sorted(present_crypto_libs))}, yet zero cryptographic assets are declared in the CBOM.",
                component=", ".join(sorted(present_crypto_libs)),
                evidence_paths=[obs_sw[l].path for l in present_crypto_libs if l in obs_sw] or bom.source_paths,
                declared_value="0 CBOM entries",
                observed_value=", ".join(sorted(present_crypto_libs)),
                remediation="Generate and link CycloneDX 1.6 CBOM entries for all algorithms, protocols, and certificates served by the crypto library.",
                standards=["CycloneDX-1.6-CBOM", "OMB-M-23-02", "SafeIoT-Cross-BOM"],
            )
        )

    # --- X2: SBOM <-> AI-BOM Runtime–Model Dependency Consistency ---
    for obs_m in evidence.ai_models:
        req_rts = obs_m.required_runtimes
        decl_m = _match_ai_model(obs_m, bom.ai_models)
        has_rt_in_sbom = any(rt in decl_sw for rt in req_rts)
        has_rt_on_device = any(rt in obs_sw for rt in req_rts)

        if req_rts and not has_rt_in_sbom:
            findings.append(
                Finding(
                    rule_id="X2",
                    domain=BomDomain.CROSS_BOM,
                    severity=Severity.HIGH,
                    epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                    title=f"SBOM<->AI-BOM gap: model '{obs_m.name}' ({obs_m.model_format}) lacks runtime in SBOM",
                    description=f"On-device {obs_m.model_format} model '{obs_m.path}' requires one of {req_rts}, none of which is declared in the SBOM (device runtime present={has_rt_on_device}).",
                    component=obs_m.name,
                    evidence_paths=[obs_m.path],
                    declared_value="no matching AI runtime in SBOM",
                    observed_value=f"model={obs_m.model_format}, required={req_rts}",
                    remediation=f"Declare the inference runtime ({'/'.join(req_rts)}) in the SBOM and link it in dependencies.",
                    standards=["CycloneDX-1.6-MLBOM", "SPDX-3.0-AI", "SafeIoT-Cross-BOM"],
                )
            )

        # Check ONNX opset vs onnxruntime version compatibility
        if obs_m.model_format == "onnx" and obs_m.opset_version:
            ort_sw = obs_sw.get("onnxruntime") or decl_sw.get("onnxruntime")
            if ort_sw and ort_sw.version:
                for min_opset, min_ort_ver in ONNX_OPSET_MIN_ORT:
                    if obs_m.opset_version >= min_opset and version_lt(ort_sw.version, min_ort_ver):
                        findings.append(
                            Finding(
                                rule_id="X2",
                                domain=BomDomain.CROSS_BOM,
                                severity=Severity.HIGH,
                                epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                                title=f"SBOM<->AI-BOM incompatibility: ONNX opset {obs_m.opset_version} vs onnxruntime@{ort_sw.version}",
                                description=f"Model '{obs_m.path}' targets ONNX opset {obs_m.opset_version}, which requires onnxruntime >= {min_ort_ver}, contradicting SBOM/device onnxruntime {ort_sw.version}.",
                                component=f"{obs_m.name} <-> onnxruntime",
                                evidence_paths=[obs_m.path],
                                declared_value=f"onnxruntime@{ort_sw.version}",
                                observed_value=f"opset {obs_m.opset_version} (needs >= {min_ort_ver})",
                                remediation=f"Upgrade onnxruntime to >= {min_ort_ver} or re-export model to a compatible opset.",
                                standards=["CycloneDX-1.6-MLBOM", "SafeIoT-Cross-BOM"],
                            )
                        )
                        break

        # Check dangling runtime_refs in declared AI-BOM
        if decl_m:
            for ref in decl_m.runtime_refs:
                if ref not in decl_sw_by_ref and ref not in decl_sw:
                    findings.append(
                        Finding(
                            rule_id="X2",
                            domain=BomDomain.CROSS_BOM,
                            severity=Severity.MEDIUM,
                            epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                            title=f"AI-BOM model '{decl_m.name}' references missing SBOM runtime '{ref}'",
                            description=f"AI-BOM dependency '{decl_m.name}' -> '{ref}' does not resolve to any SBOM software component.",
                            component=decl_m.name,
                            evidence_paths=bom.source_paths,
                            declared_value=ref,
                            observed_value="unresolved-bom-ref",
                            remediation=f"Add SBOM component with bom-ref '{ref}' or fix dependency link.",
                            standards=["CycloneDX-1.6-MLBOM", "SafeIoT-Cross-BOM"],
                        )
                    )

    # Reverse X2: SBOM/device declares an AI runtime, yet AI-BOM declares zero AI models
    if (evidence.ai_runtimes or any(s.name in {"onnxruntime", "tflite-runtime", "llama.cpp", "ncnn", "pytorch"} for s in bom.software)) and not bom.ai_models:
        rt_names = sorted({r.name for r in evidence.ai_runtimes} | {s.name for s in bom.software if s.name in {"onnxruntime", "tflite-runtime", "llama.cpp", "ncnn", "pytorch"}})
        findings.append(
            Finding(
                rule_id="X2",
                domain=BomDomain.CROSS_BOM,
                severity=Severity.MEDIUM,
                epistemic=EpistemicStatus.MANUAL_REVIEW_REQUIRED if not evidence.ai_models else EpistemicStatus.AUTOMATED_CONFIRMED,
                title=f"SBOM<->AI-BOM gap: AI runtime ({', '.join(rt_names)}) present with empty AI-BOM",
                description=f"Device/SBOM contains AI inference runtime {', '.join(rt_names)}, but AI-BOM declares zero models (observed models on device: {len(evidence.ai_models)}).",
                component=", ".join(rt_names),
                evidence_paths=[r.path for r in evidence.ai_runtimes] or bom.source_paths,
                declared_value="0 AI-BOM models",
                observed_value=", ".join(rt_names),
                remediation="Document all models executed by this runtime (or remove unused AI runtime from firmware).",
                standards=["EU-AI-Act-Annex-IV", "CycloneDX-1.6-MLBOM", "SafeIoT-Cross-BOM"],
            )
        )

    # --- X3: CBOM <-> AI-BOM Model Authenticity & Cryptographic Trust-Chain ---
    obs_certs = [c for c in evidence.crypto_assets if c.asset_type == "certificate"]
    for obs_m in evidence.ai_models:
        decl_m = _match_ai_model(obs_m, bom.ai_models)
        if decl_m and decl_m.signed_claim:
            # Claimed signed -> must have signature artifact on device AND valid CBOM key/cert ref
            if not obs_m.signature_paths:
                findings.append(
                    Finding(
                        rule_id="X3",
                        domain=BomDomain.CROSS_BOM,
                        severity=Severity.HIGH,
                        epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                        title=f"CBOM<->AI-BOM trust gap: '{obs_m.name}' claims signed deployment without signature artifact",
                        description=f"AI-BOM claims model '{obs_m.name}' is cryptographically signed, but no detached signature (.sig/.asc/.p7s/.sha256) was found alongside '{obs_m.path}'.",
                        component=obs_m.name,
                        evidence_paths=[obs_m.path],
                        declared_value="signed=true",
                        observed_value="no signature artifact",
                        remediation="Attach cryptographic signature and bind it to a valid non-expired CBOM signing certificate.",
                        standards=["CycloneDX-1.6-MLBOM", "CycloneDX-1.6-CBOM", "SafeIoT-Cross-BOM"],
                    )
                )
            if not decl_m.signing_key_refs:
                findings.append(
                    Finding(
                        rule_id="X3",
                        domain=BomDomain.CROSS_BOM,
                        severity=Severity.HIGH,
                        epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                        title=f"CBOM<->AI-BOM trust gap: '{obs_m.name}' lacks CBOM signing key/certificate reference",
                        description=f"AI-BOM marks '{obs_m.name}' as signed, but declares no dependency on a CBOM certificate/key component.",
                        component=obs_m.name,
                        evidence_paths=bom.source_paths,
                        declared_value="signed=true, signing_key_refs=[]",
                        observed_value="unlinked-signing-key",
                        remediation="Link the AI model component to its signing certificate/key bom-ref in the CBOM.",
                        standards=["CycloneDX-1.6-MLBOM", "CycloneDX-1.6-CBOM", "SafeIoT-Cross-BOM"],
                    )
                )
            else:
                # Check if linked CBOM cert on device is weak/expired/deprecated
                for kref in decl_m.signing_key_refs:
                    decl_c = decl_crypto_by_ref.get(kref)
                    if decl_c:
                        for oc in obs_certs:
                            if _crypto_matches_declared(oc, decl_c) and (oc.is_expired or oc.is_deprecated):
                                findings.append(
                                    Finding(
                                        rule_id="X3",
                                        domain=BomDomain.CROSS_BOM,
                                        severity=Severity.CRITICAL,
                                        epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                                        title=f"CBOM<->AI-BOM weak trust anchor: '{obs_m.name}' bound to weak/expired cert '{oc.name}'",
                                        description=f"Model '{obs_m.name}' relies on CBOM certificate '{oc.path}' which is expired={oc.is_expired} or deprecated={oc.is_deprecated} ({oc.algorithm}-{oc.key_bits}, {oc.signature_algorithm}).",
                                        component=f"{obs_m.name} <-> {oc.name}",
                                        evidence_paths=[obs_m.path, oc.path],
                                        declared_value=kref,
                                        observed_value=f"expired={oc.is_expired}, deprecated={oc.is_deprecated}",
                                        remediation="Re-sign model artifact with a valid SHA-256+ certificate (RSA >= 2048 / ECDSA >= P-256 / ML-DSA).",
                                        standards=["NIST-IR-8547", "EU-AI-Act-Annex-IV", "SafeIoT-Cross-BOM"],
                                    )
                                )

    # --- X4: Regulatory & Compliance Synthesis (NTIA + NIST IR 8547 + EU CRA + EU AI Act) ---
    # NTIA Minimum Elements score (7 fields: supplier, component name, version, unique id/purl, dependency graph, author/tool, timestamp)
    ntia_checks = [
        bool(bom.timestamp),
        bool(bom.authors_or_tools),
        bool(bom.software) and all(bool(s.name) for s in bom.software),
        bool(bom.software) and (sum(1 for s in bom.software if s.version) / max(len(bom.software), 1) >= 0.9),
        bool(bom.software) and (sum(1 for s in bom.software if s.purl) / max(len(bom.software), 1) >= 0.8),
        bool(bom.software) and (sum(1 for s in bom.software if s.supplier) / max(len(bom.software), 1) >= 0.5),
        bool(bom.dependencies) or len(bom.software) <= 1,
    ]
    ntia_score = sum(1 for ok in ntia_checks if ok) / len(ntia_checks)

    # NIST IR 8547 PQC readiness ratio over observed asymmetric crypto assets
    pqc_evals = [a.pqc_ready for a in evidence.crypto_assets if a.pqc_ready is not None]
    pqc_ratio = (sum(1 for p in pqc_evals if p) / len(pqc_evals)) if pqc_evals else None

    eu_cra_gaps: List[str] = []
    if ntia_score < 0.85:
        eu_cra_gaps.append(f"NTIA/CRA SBOM minimum elements incomplete ({ntia_score:.0%})")
    if any(a.asset_type == "private-key" for a in evidence.crypto_assets):
        eu_cra_gaps.append("Hardcoded private key violates EU CRA Annex I essential security requirements")

    eu_ai_act_gaps: List[str] = []
    if evidence.ai_models and not bom.ai_models:
        eu_ai_act_gaps.append("On-device AI models present without AI-BOM technical documentation (EU AI Act Annex IV)")
    for dm in bom.ai_models:
        if dm.deployment_mode != "cloud-api" and (not dm.architecture or not dm.datasets or not dm.sha256):
            eu_ai_act_gaps.append(f"Model '{dm.name}' lacks Annex IV architecture/dataset/hash provenance")

    if ntia_score < 0.85 or eu_cra_gaps or eu_ai_act_gaps:
        findings.append(
            Finding(
                rule_id="X4",
                domain=BomDomain.CROSS_BOM,
                severity=Severity.MEDIUM,
                epistemic=EpistemicStatus.AUTOMATED_CONFIRMED,
                title="Multi-regulation BOM compliance gaps detected (NTIA / NIST IR 8547 / EU CRA / EU AI Act)",
                description=(
                    f"NTIA SBOM score={ntia_score:.0%}; "
                    f"NIST PQC ready ratio={f'{pqc_ratio:.0%}' if pqc_ratio is not None else 'N/A'}; "
                    f"EU CRA gaps={len(eu_cra_gaps)}; EU AI Act gaps={len(eu_ai_act_gaps)}."
                ),
                component="compliance-posture",
                evidence_paths=bom.source_paths,
                declared_value=f"NTIA={ntia_score:.2f}",
                observed_value="; ".join(eu_cra_gaps + eu_ai_act_gaps) or "incomplete metadata",
                remediation="Complete NTIA minimum SBOM fields (supplier, purl, timestamp, dependencies), document PQC transition plan, and populate AI-BOM modelCard.",
                standards=["NTIA-Minimum-Elements", "NIST-IR-8547", "EU-CRA-Annex-I", "EU-AI-Act-Annex-IV"],
            )
        )

    posture = CompliancePosture(
        ntia_sbom_score=ntia_score,
        nist_pqc_ready_ratio=pqc_ratio,
        eu_cra_gaps=eu_cra_gaps,
        eu_ai_act_gaps=eu_ai_act_gaps,
        summary={
            "ntia_checks_passed": sum(1 for ok in ntia_checks if ok),
            "ntia_checks_total": len(ntia_checks),
            "pqc_evaluated_assets": len(pqc_evals),
        },
    )
    return findings, posture

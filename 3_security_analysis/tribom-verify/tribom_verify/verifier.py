from __future__ import annotations

import os
import time
from collections import Counter
from pathlib import Path
from typing import Iterable, List, Union

from .aibom_extractor import extract_ai_evidence
from .bom_parser import parse_bom_bundle
from .cbom_extractor import extract_crypto_evidence
from .models import (
    BomDomain,
    DeviceEvidence,
    EpistemicStatus,
    Finding,
    Severity,
    VerificationReport,
)
from .rules import run_aibom_rules, run_cbom_rules, run_cross_bom_rules, run_sbom_rules
from .sbom_extractor import extract_software_evidence
from .unpacker import unpack_artifact


def extract_device_evidence(artifact_path: Union[str, Path]) -> DeviceEvidence:
    """Stage 2 public seam: unpack artifact and extract normalized SBOM, CBOM, and AI-BOM evidence."""
    unpack_res = unpack_artifact(artifact_path)
    try:
        ev = DeviceEvidence(
            artifact_path=str(artifact_path),
            unpack_status=unpack_res.status,
            encrypted_blobs=list(unpack_res.encrypted_blobs),
            unverifiable_notes=list(unpack_res.warnings) if unpack_res.status == EpistemicStatus.UNVERIFIABLE else [],
            manual_review_notes=list(unpack_res.warnings) if unpack_res.status != EpistemicStatus.UNVERIFIABLE else [],
        )
        if unpack_res.root_dir and unpack_res.root_dir.exists():
            fcount = 0
            tbytes = 0
            for dp, _dn, fns in os.walk(unpack_res.root_dir, followlinks=False):
                for fn in fns:
                    fp = Path(dp) / fn
                    if not fp.is_symlink() and fp.is_file():
                        fcount += 1
                        try:
                            tbytes += fp.stat().st_size
                        except OSError:
                            pass
            ev.file_count = fcount
            ev.total_bytes = tbytes

            sw, runtimes, licenses = extract_software_evidence(unpack_res.root_dir)
            ev.software = sw
            ev.ai_runtimes = runtimes
            ev.detected_licenses = licenses
            ev.crypto_assets = extract_crypto_evidence(unpack_res.root_dir)
            ev.ai_models = extract_ai_evidence(unpack_res.root_dir)
        return ev
    finally:
        unpack_res.cleanup()


def verify_device_against_bom(evidence: DeviceEvidence, bom_paths: Iterable[Union[str, Path]]) -> VerificationReport:
    """Stage 3 public seam: run all 18 S/C/A/X verification rules over extracted evidence and declared BOMs."""
    t0 = time.perf_counter()
    bom = parse_bom_bundle(bom_paths)
    findings: List[Finding] = []

    # Record unverifiable encrypted/opaque firmware explicitly
    for blob in evidence.encrypted_blobs:
        findings.append(
            Finding(
                rule_id="U1",
                domain=BomDomain.SBOM,
                severity=Severity.INFO,
                epistemic=EpistemicStatus.UNVERIFIABLE,
                title="Encrypted or opaque firmware image cannot be statically unpacked",
                description=blob.reason,
                component=Path(blob.path).name,
                evidence_paths=[blob.path],
                declared_value=None,
                observed_value=f"entropy={blob.entropy}, size={blob.size_bytes}B",
                remediation="Provide decrypted firmware rootfs, build artifact, or vendor-signed attestation.",
                standards=["SafeIoT-Epistemic-Transparency"],
            )
        )

    findings.extend(run_sbom_rules(evidence, bom))
    findings.extend(run_cbom_rules(evidence, bom))
    findings.extend(run_aibom_rules(evidence, bom))
    cross_findings, compliance = run_cross_bom_rules(evidence, bom)
    findings.extend(cross_findings)

    runtime_ms = (time.perf_counter() - t0) * 1000.0
    ep_counts = dict(Counter(f.epistemic.value for f in findings))
    dom_counts = dict(Counter(f.domain.value for f in findings))
    rule_counts = dict(Counter(f.rule_id for f in findings))

    evidence_summary = {
        "unpack_status": evidence.unpack_status.value,
        "files_scanned": evidence.file_count,
        "total_bytes": evidence.total_bytes,
        "software_observed": len(evidence.software),
        "software_declared": len(bom.software),
        "crypto_observed": len(evidence.crypto_assets),
        "crypto_declared": len(bom.crypto_assets),
        "ai_models_observed": len(evidence.ai_models),
        "ai_models_declared": len(bom.ai_models),
        "ai_runtimes_observed": len(evidence.ai_runtimes),
    }

    return VerificationReport(
        artifact_path=evidence.artifact_path,
        bom_paths=list(bom.source_paths),
        findings=findings,
        compliance=compliance,
        evidence_summary=evidence_summary,
        epistemic_breakdown=ep_counts,
        domain_breakdown=dom_counts,
        rule_counts=rule_counts,
        runtime_ms=runtime_ms,
    )


def verify_artifact(artifact_path: Union[str, Path], bom_paths: Iterable[Union[str, Path]]) -> VerificationReport:
    """End-to-end public seam: unpack -> extract -> parse BOM -> verify."""
    t0 = time.perf_counter()
    evidence = extract_device_evidence(artifact_path)
    report = verify_device_against_bom(evidence, bom_paths)
    report.runtime_ms = (time.perf_counter() - t0) * 1000.0
    return report

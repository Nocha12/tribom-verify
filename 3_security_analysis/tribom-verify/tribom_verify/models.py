from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional


class EpistemicStatus(str, Enum):
    """Three-valued verification epistemology required by SafeIoT Track 2."""

    AUTOMATED_CONFIRMED = "AUTOMATED_CONFIRMED"
    MANUAL_REVIEW_REQUIRED = "MANUAL_REVIEW_REQUIRED"
    UNVERIFIABLE = "UNVERIFIABLE"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class BomDomain(str, Enum):
    SBOM = "SBOM"
    CBOM = "CBOM"
    AIBOM = "AI-BOM"
    CROSS_BOM = "CROSS-BOM"


@dataclass
class EncryptedBlobInfo:
    path: str
    size_bytes: int
    entropy: float
    reason: str


@dataclass
class UnpackResult:
    root_dir: Optional[Path]
    status: EpistemicStatus
    artifact_type: str
    cleanup_dir: Optional[Path] = None
    encrypted_blobs: List[EncryptedBlobInfo] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def cleanup(self) -> None:
        if self.cleanup_dir and self.cleanup_dir.exists():
            shutil.rmtree(self.cleanup_dir, ignore_errors=True)
            self.cleanup_dir = None


@dataclass
class SoftwareEvidence:
    name: str
    version: Optional[str]
    source: str  # opkg | apk | dpkg | pip | npm | elf-banner | elf-needed
    path: str
    license: Optional[str] = None
    purl: Optional[str] = None
    epistemic: EpistemicStatus = EpistemicStatus.AUTOMATED_CONFIRMED
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CryptoEvidence:
    asset_type: str  # certificate | private-key | protocol-config | algorithm-symbol
    name: str
    path: str
    algorithm: Optional[str] = None
    key_bits: Optional[int] = None
    signature_algorithm: Optional[str] = None
    protocol_version: Optional[str] = None
    cipher_suites: List[str] = field(default_factory=list)
    not_after: Optional[str] = None
    is_expired: bool = False
    is_self_signed: bool = False
    is_deprecated: bool = False
    pqc_ready: Optional[bool] = None
    provider_hint: Optional[str] = None
    epistemic: EpistemicStatus = EpistemicStatus.AUTOMATED_CONFIRMED
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AIModelEvidence:
    name: str
    path: str
    model_format: str  # tflite | onnx | gguf | safetensors | pytorch-pickle | ncnn
    sha256: str
    size_bytes: int
    architecture: Optional[str] = None
    opset_version: Optional[int] = None
    producer: Optional[str] = None
    license: Optional[str] = None
    required_runtimes: List[str] = field(default_factory=list)
    unsafe_opcodes: List[str] = field(default_factory=list)
    signature_paths: List[str] = field(default_factory=list)
    epistemic: EpistemicStatus = EpistemicStatus.AUTOMATED_CONFIRMED
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DeviceEvidence:
    artifact_path: str
    unpack_status: EpistemicStatus
    software: List[SoftwareEvidence] = field(default_factory=list)
    crypto_assets: List[CryptoEvidence] = field(default_factory=list)
    ai_models: List[AIModelEvidence] = field(default_factory=list)
    ai_runtimes: List[SoftwareEvidence] = field(default_factory=list)
    detected_licenses: Dict[str, List[str]] = field(default_factory=dict)
    encrypted_blobs: List[EncryptedBlobInfo] = field(default_factory=list)
    unverifiable_notes: List[str] = field(default_factory=list)
    manual_review_notes: List[str] = field(default_factory=list)
    file_count: int = 0
    total_bytes: int = 0


@dataclass
class DeclaredSoftware:
    name: str
    version: Optional[str] = None
    purl: Optional[str] = None
    licenses: List[str] = field(default_factory=list)
    supplier: Optional[str] = None
    bom_ref: Optional[str] = None
    component_type: str = "library"


@dataclass
class DeclaredCrypto:
    name: str
    asset_type: str  # algorithm | certificate | protocol | related-crypto-material
    algorithm: Optional[str] = None
    key_bits: Optional[int] = None
    protocol_version: Optional[str] = None
    provider_ref: Optional[str] = None
    bom_ref: Optional[str] = None
    oid: Optional[str] = None
    pqc_ready: Optional[bool] = None
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DeclaredAIModel:
    name: str
    version: Optional[str] = None
    model_format: Optional[str] = None
    sha256: Optional[str] = None
    architecture: Optional[str] = None
    opset_version: Optional[int] = None
    licenses: List[str] = field(default_factory=list)
    datasets: List[str] = field(default_factory=list)
    runtime_refs: List[str] = field(default_factory=list)
    signing_key_refs: List[str] = field(default_factory=list)
    signed_claim: bool = False
    deployment_mode: str = "on-device"  # on-device | cloud-api
    bom_ref: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DeclaredBOM:
    bom_format: str  # CycloneDX | SPDX | multi
    spec_version: Optional[str] = None
    source_paths: List[str] = field(default_factory=list)
    timestamp: Optional[str] = None
    authors_or_tools: List[str] = field(default_factory=list)
    software: List[DeclaredSoftware] = field(default_factory=list)
    crypto_assets: List[DeclaredCrypto] = field(default_factory=list)
    ai_models: List[DeclaredAIModel] = field(default_factory=list)
    dependencies: Dict[str, List[str]] = field(default_factory=dict)


@dataclass
class Finding:
    rule_id: str
    domain: BomDomain
    severity: Severity
    epistemic: EpistemicStatus
    title: str
    description: str
    component: str
    evidence_paths: List[str] = field(default_factory=list)
    declared_value: Optional[str] = None
    observed_value: Optional[str] = None
    remediation: Optional[str] = None
    standards: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "domain": self.domain.value,
            "severity": self.severity.value,
            "epistemic": self.epistemic.value,
            "title": self.title,
            "description": self.description,
            "component": self.component,
            "evidence_paths": self.evidence_paths,
            "declared_value": self.declared_value,
            "observed_value": self.observed_value,
            "remediation": self.remediation,
            "standards": self.standards,
        }


@dataclass
class CompliancePosture:
    ntia_sbom_score: float
    nist_pqc_ready_ratio: Optional[float]
    eu_cra_gaps: List[str] = field(default_factory=list)
    eu_ai_act_gaps: List[str] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)


@dataclass
class VerificationReport:
    artifact_path: str
    bom_paths: List[str]
    findings: List[Finding]
    compliance: CompliancePosture
    evidence_summary: Dict[str, Any]
    epistemic_breakdown: Dict[str, int]
    domain_breakdown: Dict[str, int]
    rule_counts: Dict[str, int]
    runtime_ms: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "TriBOM-Verify",
            "version": "0.1.0",
            "artifact_path": self.artifact_path,
            "bom_paths": self.bom_paths,
            "runtime_ms": round(self.runtime_ms, 2),
            "evidence_summary": self.evidence_summary,
            "epistemic_breakdown": self.epistemic_breakdown,
            "domain_breakdown": self.domain_breakdown,
            "rule_counts": self.rule_counts,
            "compliance": {
                "ntia_sbom_score": round(self.compliance.ntia_sbom_score, 4),
                "nist_pqc_ready_ratio": (
                    round(self.compliance.nist_pqc_ready_ratio, 4)
                    if self.compliance.nist_pqc_ready_ratio is not None
                    else None
                ),
                "eu_cra_gaps": self.compliance.eu_cra_gaps,
                "eu_ai_act_gaps": self.compliance.eu_ai_act_gaps,
                "summary": self.compliance.summary,
            },
            "findings": [f.to_dict() for f in self.findings],
        }

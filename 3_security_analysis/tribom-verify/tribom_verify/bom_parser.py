from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

from .models import DeclaredAIModel, DeclaredBOM, DeclaredCrypto, DeclaredSoftware
from .sbom_extractor import clean_version, normalize_pkg_name

SOFTWARE_CDX_TYPES = {"library", "application", "framework", "firmware", "operating-system", "container", "device-driver"}


def _extract_cdx_licenses(comp: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for entry in comp.get("licenses") or []:
        if not isinstance(entry, dict):
            continue
        if "expression" in entry and isinstance(entry["expression"], str):
            val = entry["expression"].strip()
            if val and val.upper() != "NOASSERTION":
                out.append(val)
        elif "license" in entry and isinstance(entry["license"], dict):
            lic = entry["license"]
            val = (lic.get("id") or lic.get("name") or "").strip()
            if val and val.upper() != "NOASSERTION":
                out.append(val)
    return out


def _props_map(comp: Dict[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for p in comp.get("properties") or []:
        if isinstance(p, dict) and p.get("name") and p.get("value") is not None:
            out[str(p["name"]).strip()] = str(p["value"]).strip()
    return out


def _extract_sha256(comp: Dict[str, Any]) -> Optional[str]:
    for h in comp.get("hashes") or []:
        if isinstance(h, dict):
            alg = str(h.get("alg") or "").upper().replace("-", "")
            if alg == "SHA256" and h.get("content"):
                return str(h["content"]).strip().lower()
    return None


def _parse_int(val: Any) -> Optional[int]:
    if val is None:
        return None
    m = re.search(r"(\d+)", str(val))
    return int(m.group(1)) if m else None


def _parse_cyclonedx(data: Dict[str, Any], bom: DeclaredBOM) -> None:
    if bom.bom_format == "unknown":
        bom.bom_format = "CycloneDX"
    elif bom.bom_format != "CycloneDX":
        bom.bom_format = "multi"

    if not bom.spec_version and data.get("specVersion"):
        bom.spec_version = str(data["specVersion"])

    meta = data.get("metadata") or {}
    if not bom.timestamp and meta.get("timestamp"):
        bom.timestamp = str(meta["timestamp"])
    tools = meta.get("tools")
    if isinstance(tools, list):
        for t in tools:
            if isinstance(t, dict) and t.get("name"):
                bom.authors_or_tools.append(str(t["name"]))
    elif isinstance(tools, dict):
        for t in tools.get("components") or []:
            if isinstance(t, dict) and t.get("name"):
                bom.authors_or_tools.append(str(t["name"]))
    for a in meta.get("authors") or []:
        if isinstance(a, dict) and a.get("name"):
            bom.authors_or_tools.append(str(a["name"]))

    # Build dependency graph first so we can attach runtime/signing refs
    for dep in data.get("dependencies") or []:
        if isinstance(dep, dict) and dep.get("ref"):
            ref = str(dep["ref"])
            bom.dependencies.setdefault(ref, [])
            for d in dep.get("dependsOn") or []:
                d_str = str(d)
                if d_str not in bom.dependencies[ref]:
                    bom.dependencies[ref].append(d_str)

    crypto_refs = set()
    sw_refs = set()

    components = data.get("components") or []
    for comp in components:
        if not isinstance(comp, dict):
            continue
        ctype = str(comp.get("type") or "library").lower()
        name = str(comp.get("name") or "").strip()
        if not name:
            continue
        bom_ref = str(comp.get("bom-ref") or name)
        props = _props_map(comp)

        if ctype == "cryptographic-asset":
            crypto_refs.add(bom_ref)
            cp = comp.get("cryptoProperties") or {}
            asset_type = str(cp.get("assetType") or "algorithm").lower()
            alg_props = cp.get("algorithmProperties") or {}
            proto_props = cp.get("protocolProperties") or {}
            cert_props = cp.get("certificateProperties") or {}

            alg_name = (
                alg_props.get("algorithm")
                or alg_props.get("primitive")
                or proto_props.get("type")
                or props.get("tribom:algorithm")
                or name
            )
            key_bits = _parse_int(
                alg_props.get("parameterSetIdentifier")
                or alg_props.get("classicalSecurityLevel")
                or props.get("tribom:key_bits")
            )
            proto_ver = None
            if proto_props.get("version"):
                ptype = str(proto_props.get("type") or "TLS").upper()
                pver = str(proto_props["version"])
                proto_ver = f"{ptype}v{pver}" if not pver.lower().startswith(("tls", "ssl")) else pver
            elif name.lower().startswith(("tlsv", "sslv")):
                proto_ver = name

            provider_ref = props.get("tribom:provider")
            if not provider_ref:
                deps = bom.dependencies.get(bom_ref, [])
                if deps:
                    provider_ref = deps[0]

            pqc_claim = props.get("tribom:pqc_ready")
            pqc_ready = (pqc_claim.lower() == "true") if pqc_claim else None
            if pqc_ready is None and alg_props.get("nistQuantumSecurityLevel"):
                pqc_ready = _parse_int(alg_props["nistQuantumSecurityLevel"]) not in (None, 0)

            bom.crypto_assets.append(
                DeclaredCrypto(
                    name=name,
                    asset_type=asset_type,
                    algorithm=str(alg_name) if alg_name else None,
                    key_bits=key_bits,
                    protocol_version=proto_ver,
                    provider_ref=provider_ref,
                    bom_ref=bom_ref,
                    oid=cp.get("oid"),
                    pqc_ready=pqc_ready,
                    details={"cert_props": cert_props, "properties": props},
                )
            )
        elif ctype == "machine-learning-model":
            mc = comp.get("modelCard") or {}
            mp = mc.get("modelParameters") or {}
            arch = mp.get("architectureFamily") or props.get("tribom:architecture")
            datasets: List[str] = []
            for ds in mp.get("datasets") or []:
                if isinstance(ds, dict):
                    val = ds.get("ref") or (ds.get("contents") or {}).get("url") or ds.get("type")
                    if val:
                        datasets.append(str(val))
                elif isinstance(ds, str):
                    datasets.append(ds)
            if props.get("tribom:dataset"):
                datasets.append(props["tribom:dataset"])

            fmt = props.get("tribom:format")
            if not fmt and "." in name:
                ext = name.rsplit(".", 1)[-1].lower()
                if ext in ("tflite", "onnx", "gguf", "safetensors", "pkl", "pt", "pth"):
                    fmt = "pytorch-pickle" if ext in ("pkl", "pt", "pth") else ext

            opset = _parse_int(props.get("tribom:opset"))
            signed_claim = props.get("tribom:signed", "").lower() in ("true", "1", "yes")
            deploy_mode = props.get("tribom:deployment", "on-device").lower()

            bom.ai_models.append(
                DeclaredAIModel(
                    name=name,
                    version=str(comp["version"]) if comp.get("version") else None,
                    model_format=fmt,
                    sha256=_extract_sha256(comp),
                    architecture=str(arch) if arch else None,
                    opset_version=opset,
                    licenses=_extract_cdx_licenses(comp),
                    datasets=datasets,
                    signed_claim=signed_claim,
                    deployment_mode=deploy_mode,
                    bom_ref=bom_ref,
                    details={"properties": props},
                )
            )
        elif ctype in SOFTWARE_CDX_TYPES:
            sw_refs.add(bom_ref)
            sup = comp.get("supplier")
            sup_name = sup.get("name") if isinstance(sup, dict) else (str(sup) if sup else None)
            bom.software.append(
                DeclaredSoftware(
                    name=normalize_pkg_name(name),
                    version=clean_version(str(comp["version"])) if comp.get("version") else None,
                    purl=str(comp["purl"]) if comp.get("purl") else None,
                    licenses=_extract_cdx_licenses(comp),
                    supplier=sup_name,
                    bom_ref=bom_ref,
                    component_type=ctype,
                )
            )

    # Second pass: resolve AI model dependency refs into runtime_refs vs signing_key_refs
    for model in bom.ai_models:
        if not model.bom_ref:
            continue
        for dep_ref in bom.dependencies.get(model.bom_ref, []):
            if dep_ref in crypto_refs:
                if dep_ref not in model.signing_key_refs:
                    model.signing_key_refs.append(dep_ref)
            else:
                if dep_ref not in model.runtime_refs:
                    model.runtime_refs.append(dep_ref)


def _parse_spdx(data: Dict[str, Any], bom: DeclaredBOM) -> None:
    if bom.bom_format == "unknown":
        bom.bom_format = "SPDX"
    elif bom.bom_format != "SPDX":
        bom.bom_format = "multi"

    if not bom.spec_version:
        bom.spec_version = str(data.get("spdxVersion") or data.get("@context") or "SPDX")

    ci = data.get("creationInfo") or {}
    if not bom.timestamp and ci.get("created"):
        bom.timestamp = str(ci["created"])
    for c in ci.get("creators") or []:
        bom.authors_or_tools.append(str(c))

    # SPDX 2.3 packages
    for pkg in data.get("packages") or []:
        if not isinstance(pkg, dict) or not pkg.get("name"):
            continue
        lics: List[str] = []
        for lk in ("licenseConcluded", "licenseDeclared"):
            lv = pkg.get(lk)
            if isinstance(lv, str) and lv.strip() and lv.strip().upper() not in ("NOASSERTION", "NONE"):
                if lv.strip() not in lics:
                    lics.append(lv.strip())
        purl = None
        for er in pkg.get("externalRefs") or []:
            if isinstance(er, dict) and er.get("referenceType") == "purl":
                purl = er.get("referenceLocator")
        bom.software.append(
            DeclaredSoftware(
                name=normalize_pkg_name(str(pkg["name"])),
                version=clean_version(str(pkg["versionInfo"])) if pkg.get("versionInfo") else None,
                purl=purl,
                licenses=lics,
                supplier=str(pkg["supplier"]) if pkg.get("supplier") else None,
                bom_ref=str(pkg.get("SPDXID") or pkg["name"]),
            )
        )

    # SPDX 3.0 @graph elements (software_Package & ai_AIPackage)
    for elem in data.get("@graph") or []:
        if not isinstance(elem, dict):
            continue
        etype = str(elem.get("type") or elem.get("@type") or "")
        name = str(elem.get("name") or "").strip()
        if not name:
            continue
        if etype in ("software_Package", "Package"):
            bom.software.append(
                DeclaredSoftware(
                    name=normalize_pkg_name(name),
                    version=clean_version(str(elem["software_packageVersion"])) if elem.get("software_packageVersion") else None,
                    purl=elem.get("software_packageUrl"),
                    bom_ref=str(elem.get("spdxId") or name),
                )
            )
        elif etype in ("ai_AIPackage", "AIPackage"):
            bom.ai_models.append(
                DeclaredAIModel(
                    name=name,
                    version=str(elem["software_packageVersion"]) if elem.get("software_packageVersion") else None,
                    architecture=elem.get("ai_typeOfModel"),
                    bom_ref=str(elem.get("spdxId") or name),
                )
            )


def parse_bom_bundle(paths: Iterable[Union[str, Path]]) -> DeclaredBOM:
    """Parse one or more CycloneDX 1.5/1.6 or SPDX 2.3/3.0 JSON BOM files into a unified DeclaredBOM."""
    bom = DeclaredBOM(bom_format="unknown")
    for raw_p in paths:
        p = Path(raw_p)
        bom.source_paths.append(str(p))
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"BOM file must contain a JSON object: {p}")
        if data.get("bomFormat") == "CycloneDX" or "components" in data:
            _parse_cyclonedx(data, bom)
        elif "spdxVersion" in data or "packages" in data or "@graph" in data:
            _parse_spdx(data, bom)
        else:
            raise ValueError(f"Unrecognized BOM schema in {p}")
    return bom

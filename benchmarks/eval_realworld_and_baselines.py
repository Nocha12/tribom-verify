#!/usr/bin/env python3
"""Real-world public IoT firmware + Syft/Trivy baseline evaluation (run on any Linux x86_64 host with syft/trivy/unsquashfs)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "3_security_analysis" / "tribom-verify"))
sys.path.insert(0, str(ROOT / "benchmarks"))

from build_tribom_bench import build_all  # noqa: E402
from eval_benchmark import ALL_RULES, _effective_rules, evaluate_suite  # noqa: E402
from tribom_verify.verifier import extract_device_evidence, verify_artifact  # noqa: E402

OPENWRT_MIRRORS = [
    "https://ftp.kaist.ac.kr/openwrt",
    "https://downloads.cdn.openwrt.org",
    "https://archive.openwrt.org",
    "https://downloads.openwrt.org",
]

PUBLIC_IOT_ARTIFACTS = [
    {
        "id": "openwrt-23.05.5-x86-64",
        "arch": "x86_64",
        "pkg_mgr": "opkg",
        "kind": "openwrt-rootfs-tar",
        "urls": [f"{m}/releases/23.05.5/targets/x86/64/openwrt-23.05.5-x86-64-rootfs.tar.gz" for m in OPENWRT_MIRRORS],
        "filename": "openwrt-23.05.5-x86-64-rootfs.tar.gz",
    },
    {
        "id": "openwrt-22.03.7-x86-64",
        "arch": "x86_64",
        "pkg_mgr": "opkg",
        "kind": "openwrt-rootfs-tar",
        "urls": [f"{m}/releases/22.03.7/targets/x86/64/openwrt-22.03.7-x86-64-rootfs.tar.gz" for m in OPENWRT_MIRRORS],
        "filename": "openwrt-22.03.7-x86-64-rootfs.tar.gz",
    },
    {
        "id": "openwrt-21.02.7-x86-64",
        "arch": "x86_64",
        "pkg_mgr": "opkg",
        "kind": "openwrt-rootfs-tar",
        "urls": [f"{m}/releases/21.02.7/targets/x86/64/openwrt-21.02.7-x86-64-rootfs.tar.gz" for m in OPENWRT_MIRRORS],
        "filename": "openwrt-21.02.7-x86-64-rootfs.tar.gz",
    },
    {
        "id": "openwrt-23.05.5-x86-64-squashfs",
        "arch": "x86_64",
        "pkg_mgr": "opkg",
        "kind": "openwrt-squashfs",
        "urls": [f"{m}/releases/23.05.5/targets/x86/64/openwrt-23.05.5-x86-64-generic-squashfs-rootfs.img.gz" for m in OPENWRT_MIRRORS],
        "filename": "openwrt-23.05.5-x86-64-generic-squashfs-rootfs.img.gz",
    },
    {
        "id": "openwrt-23.05.5-arm64",
        "arch": "aarch64",
        "pkg_mgr": "opkg",
        "kind": "openwrt-rootfs-tar",
        "urls": [f"{m}/releases/23.05.5/targets/armsr/armv8/openwrt-23.05.5-armsr-armv8-rootfs.tar.gz" for m in OPENWRT_MIRRORS],
        "filename": "openwrt-23.05.5-armsr-armv8-rootfs.tar.gz",
    },
    {
        "id": "openwrt-23.05.5-arm64-squashfs",
        "arch": "aarch64",
        "pkg_mgr": "opkg",
        "kind": "openwrt-squashfs",
        "urls": [f"{m}/releases/23.05.5/targets/armsr/armv8/openwrt-23.05.5-armsr-armv8-generic-squashfs-rootfs.img.gz" for m in OPENWRT_MIRRORS],
        "filename": "openwrt-23.05.5-armsr-armv8-generic-squashfs-rootfs.img.gz",
    },
    {
        "id": "openwrt-23.05.5-mips-be",
        "arch": "mips_24kc",
        "pkg_mgr": "opkg",
        "kind": "openwrt-rootfs-tar",
        "urls": [f"{m}/releases/23.05.5/targets/malta/be/openwrt-23.05.5-malta-be-default-rootfs.tar.gz" for m in OPENWRT_MIRRORS],
        "filename": "openwrt-23.05.5-malta-be-default-rootfs.tar.gz",
    },
    {
        "id": "openwrt-23.05.5-mips-be-squashfs",
        "arch": "mips_24kc",
        "pkg_mgr": "opkg",
        "kind": "openwrt-squashfs",
        "urls": [f"{m}/releases/23.05.5/targets/malta/be/openwrt-23.05.5-malta-be-rootfs-squashfs.img.gz" for m in OPENWRT_MIRRORS],
        "filename": "openwrt-23.05.5-malta-be-rootfs-squashfs.img.gz",
    },
    {
        "id": "alpine-3.20.3-x86-64",
        "arch": "x86_64",
        "pkg_mgr": "apk",
        "kind": "alpine-rootfs-tar",
        "urls": ["https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/alpine-minirootfs-3.20.3-x86_64.tar.gz"],
        "filename": "alpine-minirootfs-3.20.3-x86_64.tar.gz",
    },
    {
        "id": "alpine-3.18.9-x86-64",
        "arch": "x86_64",
        "pkg_mgr": "apk",
        "kind": "alpine-rootfs-tar",
        "urls": ["https://dl-cdn.alpinelinux.org/alpine/v3.18/releases/x86_64/alpine-minirootfs-3.18.9-x86_64.tar.gz"],
        "filename": "alpine-minirootfs-3.18.9-x86_64.tar.gz",
    },
    {
        "id": "alpine-3.20.3-arm64",
        "arch": "aarch64",
        "pkg_mgr": "apk",
        "kind": "alpine-rootfs-tar",
        "urls": ["https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/aarch64/alpine-minirootfs-3.20.3-aarch64.tar.gz"],
        "filename": "alpine-minirootfs-3.20.3-aarch64.tar.gz",
    },
    {
        "id": "ubuntu-base-22.04.5-arm64",
        "arch": "aarch64",
        "pkg_mgr": "dpkg",
        "kind": "ubuntu-rootfs-tar",
        "urls": ["https://cdimage.ubuntu.com/ubuntu-base/releases/22.04/release/ubuntu-base-22.04.5-base-arm64.tar.gz"],
        "filename": "ubuntu-base-22.04.5-base-arm64.tar.gz",
    },
]

# Official public multi-format edge-AI models (TFLite Micro, ONNX Model Zoo, Safetensors, GGUF)
PUBLIC_EDGE_MODELS = [
    {
        "id": "tflm-hello-world",
        "filename": "hello_world_int8.tflite",
        "url": "https://raw.githubusercontent.com/tensorflow/tflite-micro/main/tensorflow/lite/micro/examples/hello_world/models/hello_world_int8.tflite",
    },
    {
        "id": "tflm-person-detect",
        "filename": "person_detect.tflite",
        "url": "https://raw.githubusercontent.com/tensorflow/tflite-micro/main/tensorflow/lite/micro/models/person_detect.tflite",
    },
    {
        "id": "onnx-mnist-12",
        "filename": "mnist-12.onnx",
        "url": "https://github.com/onnx/models/raw/main/validated/vision/classification/mnist/model/mnist-12.onnx",
    },
    {
        "id": "onnx-squeezenet-12",
        "filename": "squeezenet1.0-12.onnx",
        "url": "https://github.com/onnx/models/raw/main/validated/vision/classification/squeezenet/model/squeezenet1.0-12.onnx",
    },
    {
        "id": "hf-tiny-gpt2-safetensors",
        "filename": "tiny_gpt2.safetensors",
        "url": "https://huggingface.co/hf-internal-testing/tiny-random-gpt2/resolve/main/model.safetensors",
    },
    {
        "id": "ggml-stories15m-q4",
        "filename": "stories15M-q4_0.gguf",
        "url": "https://huggingface.co/ggml-org/models/resolve/main/tinyllamas/stories15M-q4_0.gguf",
    },
]


MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024
MAX_GUNZIP_BYTES = 256 * 1024 * 1024


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _copy_bounded(src_fp: Any, dst_fp: Any, max_bytes: int) -> int:
    total = 0
    while True:
        chunk = src_fp.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"stream exceeded byte cap ({max_bytes} B)")
        dst_fp.write(chunk)
    return total


def _download(urls: Any, dest: Path, max_bytes: int = MAX_DOWNLOAD_BYTES) -> bool:
    if dest.exists() and 100 < dest.stat().st_size <= max_bytes:
        return True
    dest.parent.mkdir(parents=True, exist_ok=True)
    url_list = [urls] if isinstance(urls, str) else list(urls)
    for url in url_list:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "TriBOM-Verify-Eval/0.1"})
            with urllib.request.urlopen(req, timeout=30) as resp, open(dest, "wb") as out:
                _copy_bounded(resp, out, max_bytes)
            if dest.exists() and dest.stat().st_size > 100:
                return True
        except Exception as e:
            print(f"  [warn] download failed {url}: {e}")
            if dest.exists():
                dest.unlink(missing_ok=True)
    return False


def _ensure_syft_trivy(tools_bin: Path) -> Dict[str, Optional[str]]:
    tools_bin.mkdir(parents=True, exist_ok=True)
    found: Dict[str, Optional[str]] = {
        "syft": shutil.which("syft") or (str(tools_bin / "syft") if (tools_bin / "syft").exists() else None),
        "trivy": shutil.which("trivy") or (str(tools_bin / "trivy") if (tools_bin / "trivy").exists() else None),
    }
    installers = {
        "syft": "https://raw.githubusercontent.com/anchore/syft/main/install.sh",
        "trivy": "https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh",
    }
    for tname, inst_url in installers.items():
        if found[tname]:
            continue
        script_path = tools_bin / f".install_{tname}.sh"
        try:
            if _download(inst_url, script_path):
                subprocess.run(
                    ["sh", str(script_path), "-b", str(tools_bin)],
                    check=True, capture_output=True, timeout=180,
                )
                if (tools_bin / tname).exists():
                    found[tname] = str(tools_bin / tname)
        except Exception as e:
            print(f"  [warn] {tname} install skipped: {e}")
        finally:
            script_path.unlink(missing_ok=True)
    return found


def _run_syft_sbom(syft_bin: str, target_dir: Path, out_json: Path) -> Optional[float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [syft_bin, f"dir:{target_dir}", "-o", f"cyclonedx-json={out_json}", "-q"],
        capture_output=True, text=True, timeout=120,
    )
    if proc.returncode != 0 or not out_json.exists():
        return None
    return (time.perf_counter() - t0) * 1000.0


def _run_trivy_sbom(trivy_bin: str, target_dir: Path, out_json: Path) -> Optional[float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [trivy_bin, "fs", "--format", "cyclonedx", "--output", str(out_json), "--quiet", str(target_dir)],
        capture_output=True, text=True, timeout=120,
    )
    if proc.returncode != 0 or not out_json.exists():
        return None
    return (time.perf_counter() - t0) * 1000.0


def _evaluate_baseline_on_bench(tool_name: str, tool_bin: str, bench_dir: Path) -> Dict[str, Any]:
    """Compare what Syft/Trivy can detect vs TriBOM-Bench's 18-rule ground truth.

    Syft/Trivy generate SBOMs (software components + optional Trivy CVEs), so we map their
    extracted package list against the declared BOM for SBOM rules S1/S2/S3/S4 only
    (they cannot extract CBOM certs/configs/ELF symbols, AI-BOM models/pickles, or Cross-BOM X1-X4).
    """
    case_dirs = sorted(p for p in bench_dir.iterdir() if p.is_dir() and (p / "ground_truth.json").exists())
    SBOM_RULES = ("S1", "S2", "S3", "S4", "S5")
    tp = fp = fn = tn = 0
    sbom_tp = sbom_fp = sbom_fn = sbom_tn = 0
    t0 = time.perf_counter()
    tmp_out = bench_dir / f"_baseline_{tool_name}"
    tmp_out.mkdir(exist_ok=True)

    from tribom_verify.bom_parser import parse_bom_bundle
    from tribom_verify.cve_db import match_cves

    for cdir in case_dirs:
        gt = json.loads((cdir / "ground_truth.json").read_text(encoding="utf-8"))
        artifact = cdir / gt["artifact"]
        expected = set(gt["expected_rules"])
        observed = set()

        if artifact.is_dir():
            gen_path = tmp_out / f"{gt['case_id']}.cdx.json"
            if tool_name == "syft":
                _run_syft_sbom(tool_bin, artifact, gen_path)
            else:
                _run_trivy_sbom(tool_bin, artifact, gen_path)

            if gen_path.exists():
                gen_bom = parse_bom_bundle([gen_path])
                decl_bom = parse_bom_bundle([cdir / b for b in gt["boms"]])
                gen_sw = {s.name: s for s in gen_bom.software}
                decl_sw = {s.name: s for s in decl_bom.software}

                for name, gs in gen_sw.items():
                    if name not in decl_sw:
                        observed.add("S1")
                    else:
                        ds = decl_sw[name]
                        if ds.version and gs.version and ds.version != gs.version:
                            observed.add("S3")
                        if not ds.licenses:
                            observed.add("S4")
                        elif gs.licenses and not (set(x.upper() for x in gs.licenses) & set(x.upper() for x in ds.licenses)):
                            observed.add("S4")
                    if tool_name == "trivy" and match_cves(name, gs.version):
                        observed.add("S5")
                for name in decl_sw:
                    if name not in gen_sw:
                        observed.add("S2")

        for r in ALL_RULES:
            in_exp = r in expected
            in_obs = r in observed
            if in_exp and in_obs:
                tp += 1
            elif (not in_exp) and in_obs:
                fp += 1
            elif in_exp and (not in_obs):
                fn += 1
            else:
                tn += 1
            if r in SBOM_RULES:
                if in_exp and in_obs:
                    sbom_tp += 1
                elif (not in_exp) and in_obs:
                    sbom_fp += 1
                elif in_exp and (not in_obs):
                    sbom_fn += 1
                else:
                    sbom_tn += 1

    shutil.rmtree(tmp_out, ignore_errors=True)
    prec = tp / (tp + fp) if (tp + fp) else 1.0
    rec = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    s_prec = sbom_tp / (sbom_tp + sbom_fp) if (sbom_tp + sbom_fp) else 1.0
    s_rec = sbom_tp / (sbom_tp + sbom_fn) if (sbom_tp + sbom_fn) else 1.0
    s_f1 = (2 * s_prec * s_rec / (s_prec + s_rec)) if (s_prec + s_rec) else 0.0
    return {
        "tool": tool_name,
        "supported_domains": ["SBOM"],
        "unsupported_domains": ["CBOM", "AI-BOM", "Cross-BOM"],
        "note": "Primary comparison reports SBOM-only rules (S1-S5) fairly; CBOM/AI-BOM/Cross-BOM are N/A for SBOM-only scanners. S2 FPs occur where scanner does not parse OpenWrt opkg metadata.",
        "sbom_only_metrics": {
            "tp": sbom_tp, "fp": sbom_fp, "fn": sbom_fn, "tn": sbom_tn,
            "precision": round(s_prec, 4),
            "recall": round(s_rec, 4),
            "f1": round(s_f1, 4),
            "fpr": round(sbom_fp / (sbom_fp + sbom_tn), 4) if (sbom_fp + sbom_tn) else 0.0,
            "fnr": round(sbom_fn / (sbom_fn + sbom_tp), 4) if (sbom_fn + sbom_tp) else 0.0,
        },
        "unified_18_rule_coverage": {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
        },
        "runtime_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def _audit_real_openwrt(work_dir: Path, tools: Dict[str, Optional[str]]) -> List[Dict[str, Any]]:
    dl_dir = work_dir / "downloads"
    dl_dir.mkdir(parents=True, exist_ok=True)
    results: List[Dict[str, Any]] = []

    # Download real public multi-format edge-AI models (TFLite, ONNX, Safetensors, GGUF)
    model_files: List[Path] = []
    for m in PUBLIC_EDGE_MODELS:
        mp = dl_dir / m["filename"]
        if _download(m["url"], mp):
            model_files.append(mp)

    for art in PUBLIC_IOT_ARTIFACTS:
        fp = dl_dir / art["filename"]
        if not _download(art["urls"], fp):
            continue

        # Prepare artifact path (gunzip squashfs .img.gz -> .img)
        target_artifact = fp
        if art["kind"] == "openwrt-squashfs" and fp.name.endswith(".gz"):
            import gzip
            raw_img = dl_dir / fp.name[:-3]
            if raw_img.exists() and raw_img.stat().st_size > MAX_GUNZIP_BYTES:
                print(f"  [warn] cached {raw_img.name} exceeds gunzip cap ({MAX_GUNZIP_BYTES} B); removing")
                raw_img.unlink(missing_ok=True)
            if not raw_img.exists():
                try:
                    with gzip.open(fp, "rb") as gz, open(raw_img, "wb") as out:
                        _copy_bounded(gz, out, MAX_GUNZIP_BYTES)
                except ValueError as e:
                    print(f"  [warn] gunzip cap exceeded for {fp.name}: {e}")
                    raw_img.unlink(missing_ok=True)
                    continue
            target_artifact = raw_img

        t0 = time.perf_counter()
        ev = extract_device_evidence(target_artifact)
        extract_ms = (time.perf_counter() - t0) * 1000.0

        # If we have syft, run syft on an unpacked copy to simulate a "vendor auto-generated SBOM"
        # and then audit that Syft SBOM with TriBOM-Verify!
        syft_audit: Dict[str, Any] = {}
        if tools.get("syft"):
            from tribom_verify.unpacker import unpack_artifact
            unp = unpack_artifact(target_artifact)
            try:
                if unp.root_dir and unp.root_dir.exists():
                    # Create Edge-AI augmented variants on representative ARM64 & x86_64 edge gateways with real TFLite/ONNX/Safetensors/GGUF models
                    if art["id"] in ("openwrt-23.05.5-x86-64", "openwrt-23.05.5-arm64", "alpine-3.20.3-arm64") and model_files:
                        ai_dir = unp.root_dir / "opt/edge-ai/models"
                        ai_dir.mkdir(parents=True, exist_ok=True)
                        for mf in model_files:
                            shutil.copy2(mf, ai_dir / mf.name)

                    syft_bom = work_dir / f"syft_{art['id']}.cdx.json"
                    syft_ms = _run_syft_sbom(tools["syft"], unp.root_dir, syft_bom)
                    if syft_ms is not None:
                        rep = verify_artifact(unp.root_dir, [syft_bom])
                        s5_cves = sorted({
                            f"{f.component}:{f.title.split(':', 1)[0].split()[-1]}({f.epistemic.value})"
                            for f in rep.findings if f.rule_id == "S5"
                        })
                        syft_audit = {
                            "syft_runtime_ms": round(syft_ms, 2),
                            "syft_declared_sw": rep.evidence_summary["software_declared"],
                            "syft_declared_cbom": rep.evidence_summary["crypto_declared"],
                            "syft_declared_aibom": rep.evidence_summary["ai_models_declared"],
                            "tribom_runtime_ms": round(rep.runtime_ms, 2),
                            "tribom_findings_on_syft_bom": len(rep.findings),
                            "rule_counts": rep.rule_counts,
                            "epistemic_breakdown": rep.epistemic_breakdown,
                            "s5_cves_detected": s5_cves,
                            "ntia_score": round(rep.compliance.ntia_sbom_score, 4),
                            "pqc_ready_ratio": rep.compliance.nist_pqc_ready_ratio,
                        }
            finally:
                unp.cleanup()

        crypto_providers = sorted({c.provider_hint for c in ev.crypto_assets if c.provider_hint})
        results.append({
            "artifact_id": art["id"],
            "arch": art.get("arch", "unknown"),
            "pkg_mgr": art.get("pkg_mgr", "unknown"),
            "kind": art["kind"],
            "crypto_providers": crypto_providers,
            "size_bytes": target_artifact.stat().st_size,
            "sha256": _sha256_file(target_artifact)[:16],
            "unpack_status": ev.unpack_status.value,
            "files_scanned": ev.file_count,
            "extract_ms": round(extract_ms, 2),
            "software_observed": len(ev.software),
            "crypto_observed": len(ev.crypto_assets),
            "ai_models_observed": len(ev.ai_models),
            "sample_software": [f"{s.name}@{s.version}({s.source})" for s in ev.software[:10]],
            "sample_crypto": [f"{c.asset_type}:{c.name}" for c in ev.crypto_assets[:10]],
            "syft_vendor_bom_audit": syft_audit,
        })
        print(
            f"[RealIoT] {art['id']}: status={ev.unpack_status.value} files={ev.file_count} "
            f"sw={len(ev.software)} crypto={len(ev.crypto_assets)} extract={extract_ms:.1f}ms "
            f"syft_audit_findings={syft_audit.get('tribom_findings_on_syft_bom', 'N/A')}"
        )

    return results


def _audit_real_edge_models(work_dir: Path) -> List[Dict[str, Any]]:
    from tribom_verify.aibom_extractor import extract_ai_evidence
    dl_dir = work_dir / "downloads"
    with tempfile.TemporaryDirectory(prefix="tribom_models_") as td:
        stage = Path(td)
        for m in PUBLIC_EDGE_MODELS:
            mp = dl_dir / m["filename"]
            if mp.exists():
                shutil.copy2(mp, stage / m["filename"])
        t0 = time.perf_counter()
        extracted = extract_ai_evidence(stage)
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        out = []
        for em in extracted:
            out.append({
                "name": em.name,
                "format": em.model_format,
                "size_bytes": em.size_bytes,
                "sha256_prefix": em.sha256[:16],
                "architecture": em.architecture,
                "opset_version": em.opset_version,
                "producer": em.producer,
                "license": em.license,
                "required_runtimes": em.required_runtimes,
                "unsafe_opcodes": em.unsafe_opcodes,
                "epistemic": em.epistemic.value,
                "extract_batch_ms": ms,
            })
        return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work-dir", default="benchmarks/work/realworld-eval")
    ap.add_argument("--out-json", default="benchmarks/results/realworld-eval.json")
    ap.add_argument("--tools-bin", default=str(Path("benchmarks/work/.tools/bin")))
    args = ap.parse_args()

    work = Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)
    bench_dir = work / "tribom-bench"
    build_all(bench_dir)

    tools = _ensure_syft_trivy(Path(args.tools_bin))
    print("Baseline tools:", tools)

    bench_full = evaluate_suite(bench_dir)
    ablations = {
        "TriBOM-Verify (Full)": bench_full,
        "SBOM-only": evaluate_suite(bench_dir, {"SBOM"}, filter_expected=False),
        "CBOM-only": evaluate_suite(bench_dir, {"CBOM"}, filter_expected=False),
        "AI-BOM-only": evaluate_suite(bench_dir, {"AI-BOM"}, filter_expected=False),
        "No Cross-BOM (S+C+A)": evaluate_suite(bench_dir, {"SBOM", "CBOM", "AI-BOM"}, filter_expected=False),
    }
    in_domain_ablations = {
        "SBOM-only (in-domain S1-S5/U1)": evaluate_suite(bench_dir, {"SBOM"}, filter_expected=True),
        "CBOM-only (in-domain C1-C5)": evaluate_suite(bench_dir, {"CBOM"}, filter_expected=True),
        "AI-BOM-only (in-domain A1-A4)": evaluate_suite(bench_dir, {"AI-BOM"}, filter_expected=True),
        "S+C+A (in-domain without Cross-BOM)": evaluate_suite(bench_dir, {"SBOM", "CBOM", "AI-BOM"}, filter_expected=True),
    }

    baselines: Dict[str, Any] = {}
    for tname in ("syft", "trivy"):
        if tools.get(tname):
            baselines[tname] = _evaluate_baseline_on_bench(tname, tools[tname], bench_dir)
            print(f"[Baseline {tname}] {baselines[tname]}")

    real_iot = _audit_real_openwrt(work, tools)
    real_models = _audit_real_edge_models(work)

    summary = {
        "tribom_bench": {
            "full": bench_full,
            "ablations_unified_coverage": {
                k: {m: v[m] for m in ("tp", "fp", "fn", "precision", "recall", "f1", "fpr", "fnr", "total_runtime_ms")}
                for k, v in ablations.items()
            },
            "ablations_in_domain": {
                k: {m: v[m] for m in ("tp", "fp", "fn", "precision", "recall", "f1", "fpr", "fnr", "total_runtime_ms")}
                for k, v in in_domain_ablations.items()
            },
            "baselines": baselines,
        },
        "real_world_iot": real_iot,
        "real_world_edge_models": real_models,
    }
    out_p = Path(args.out_json)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Saved full evaluation results to {out_p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

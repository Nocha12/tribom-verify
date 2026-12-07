#!/usr/bin/env python3
"""Evaluate TriBOM-Verify (and ablations) against TriBOM-Bench ground truth."""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Set

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "3_security_analysis" / "tribom-verify"))

from tribom_verify.verifier import verify_artifact  # noqa: E402

ALL_RULES = [
    "S1", "S2", "S3", "S4", "S5",
    "C1", "C2", "C3", "C4", "C5",
    "A1", "A2", "A3", "A4",
    "X1", "X2", "X3", "X4",
    "U1",
]


def _effective_rules(report) -> Set[str]:
    """Rules triggered by actionable findings plus UNVERIFIABLE U1/A3 findings (excludes INFO PQC advisory on clean RSA-2048)."""
    out: Set[str] = set()
    for f in report.findings:
        if f.rule_id == "C3" and f.severity.value == "INFO":
            continue
        out.add(f.rule_id)
    return out


def evaluate_suite(bench_dir: Path, allowed_domains: Set[str] | None = None, filter_expected: bool = False) -> Dict:
    case_dirs = sorted(p for p in bench_dir.iterdir() if p.is_dir() and (p / "ground_truth.json").exists())
    tp = fp = fn = tn = 0
    per_rule: Dict[str, Dict[str, int]] = {r: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for r in ALL_RULES}
    per_domain: Dict[str, Dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    epistemic_hits = 0
    epistemic_total = 0
    case_results: List[Dict] = []
    t_start = time.perf_counter()

    def rule_domain(r: str) -> str:
        if r.startswith("S") or r == "U1":
            return "SBOM"
        if r.startswith("C"):
            return "CBOM"
        if r.startswith("A"):
            return "AI-BOM"
        return "CROSS-BOM"

    for cdir in case_dirs:
        gt = json.loads((cdir / "ground_truth.json").read_text(encoding="utf-8"))
        artifact = cdir / gt["artifact"]
        boms = [cdir / b for b in gt["boms"]]
        report = verify_artifact(artifact, boms)

        expected = set(gt["expected_rules"])
        observed = _effective_rules(report)
        if allowed_domains is not None:
            observed = {r for r in observed if rule_domain(r) in allowed_domains}
            if filter_expected:
                expected = {r for r in expected if rule_domain(r) in allowed_domains}

        active_rules = [r for r in ALL_RULES if allowed_domains is None or not filter_expected or rule_domain(r) in allowed_domains]
        for r in active_rules:
            in_exp = r in expected
            in_obs = r in observed
            dom = rule_domain(r)
            if in_exp and in_obs:
                tp += 1
                per_rule[r]["tp"] += 1
                per_domain[dom]["tp"] += 1
            elif (not in_exp) and in_obs:
                fp += 1
                per_rule[r]["fp"] += 1
                per_domain[dom]["fp"] += 1
            elif in_exp and (not in_obs):
                fn += 1
                per_rule[r]["fn"] += 1
                per_domain[dom]["fn"] += 1
            else:
                tn += 1
                per_rule[r]["tn"] += 1

        exp_ep = set(gt.get("expected_epistemic", []))
        obs_ep = {f.epistemic.value for f in report.findings}
        if exp_ep and expected:
            epistemic_total += 1
            if exp_ep.issubset(obs_ep):
                epistemic_hits += 1

        case_results.append({
            "case_id": gt["case_id"],
            "category": gt["category"],
            "expected": sorted(expected),
            "observed": sorted(observed),
            "exact_match": expected == observed,
            "false_positives": sorted(observed - expected),
            "false_negatives": sorted(expected - observed),
            "runtime_ms": round(report.runtime_ms, 2),
        })

    total_ms = (time.perf_counter() - t_start) * 1000.0
    prec = tp / (tp + fp) if (tp + fp) else 1.0
    rec = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    dom_metrics = {}
    for dom in ("SBOM", "CBOM", "AI-BOM", "CROSS-BOM"):
        d = per_domain[dom]
        dp = d["tp"] / (d["tp"] + d["fp"]) if (d["tp"] + d["fp"]) else 1.0
        dr = d["tp"] / (d["tp"] + d["fn"]) if (d["tp"] + d["fn"]) else 1.0
        df1 = (2 * dp * dr / (dp + dr)) if (dp + dr) else 0.0
        dom_metrics[dom] = {"tp": d["tp"], "fp": d["fp"], "fn": d["fn"], "precision": round(dp, 4), "recall": round(dr, 4), "f1": round(df1, 4)}

    return {
        "cases_evaluated": len(case_dirs),
        "exact_case_matches": sum(1 for c in case_results if c["exact_match"]),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "epistemic_accuracy": round(epistemic_hits / epistemic_total, 4) if epistemic_total else 1.0,
        "total_runtime_ms": round(total_ms, 2),
        "per_domain": dom_metrics,
        "per_rule": per_rule,
        "cases": case_results,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bench-dir", required=True)
    ap.add_argument("--out-json", required=True)
    args = ap.parse_args()

    bdir = Path(args.bench_dir)
    full = evaluate_suite(bdir)
    ablations = {
        "TriBOM-Verify (Full Unified + Cross-BOM)": full,
        "Ablation: SBOM-only (unified coverage)": evaluate_suite(bdir, {"SBOM"}, filter_expected=False),
        "Ablation: CBOM-only (unified coverage)": evaluate_suite(bdir, {"CBOM"}, filter_expected=False),
        "Ablation: AI-BOM-only (unified coverage)": evaluate_suite(bdir, {"AI-BOM"}, filter_expected=False),
        "Ablation: No Cross-BOM (S+C+A unified)": evaluate_suite(bdir, {"SBOM", "CBOM", "AI-BOM"}, filter_expected=False),
    }
    in_domain_ablations = {
        "In-domain: SBOM-only": evaluate_suite(bdir, {"SBOM"}, filter_expected=True),
        "In-domain: CBOM-only": evaluate_suite(bdir, {"CBOM"}, filter_expected=True),
        "In-domain: AI-BOM-only": evaluate_suite(bdir, {"AI-BOM"}, filter_expected=True),
        "In-domain: S+C+A (no Cross-BOM)": evaluate_suite(bdir, {"SBOM", "CBOM", "AI-BOM"}, filter_expected=True),
    }

    out = {
        "full": full,
        "ablations": {k: {m: v[m] for m in ("tp", "fp", "fn", "precision", "recall", "f1", "fpr", "fnr")} for k, v in ablations.items()},
        "ablations_in_domain": {k: {m: v[m] for m in ("tp", "fp", "fn", "precision", "recall", "f1", "fpr", "fnr")} for k, v in in_domain_ablations.items()},
    }
    Path(args.out_json).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out_json).write_text(json.dumps(out, indent=2), encoding="utf-8")

    print(f"TriBOM-Bench ({full['cases_evaluated']} cases): exact={full['exact_case_matches']}/{full['cases_evaluated']} "
          f"P={full['precision']:.4f} R={full['recall']:.4f} F1={full['f1']:.4f} "
          f"FPR={full['fpr']:.4f} FNR={full['fnr']:.4f} runtime={full['total_runtime_ms']:.1f}ms")
    for name, m in out["ablations"].items():
        print(f"  {name:42s} | TP={m['tp']:2d} FP={m['fp']:2d} FN={m['fn']:2d} | P={m['precision']:.3f} R={m['recall']:.3f} F1={m['f1']:.3f}")
    mismatches = [c for c in full["cases"] if not c["exact_match"]]
    if mismatches:
        print("MISMATCHES:")
        for c in mismatches:
            print(" ", c)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

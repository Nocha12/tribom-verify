from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "3_security_analysis" / "tribom-verify"))
sys.path.insert(0, str(ROOT / "benchmarks"))

from tribom_verify import cli
from build_tribom_bench import build_all
from eval_benchmark import evaluate_suite


class TestCliAndBench(unittest.TestCase):
    def test_cli_verify_writes_json_md_sarif_and_fail_on_high(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            fw = td_path / "fw"
            (fw / "etc" / "ssl" / "private").mkdir(parents=True)
            (fw / "etc" / "ssl" / "private" / "dev.key").write_text(
                "-----BEGIN " "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest\n-----END " "RSA PRIVATE KEY-----\n",
                encoding="utf-8",
            )
            bom = td_path / "bom.cdx.json"
            bom.write_text(
                json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}),
                encoding="utf-8",
            )
            out_dir = td_path / "out"
            rc = cli.main(
                [
                    "verify",
                    "--artifact",
                    str(fw),
                    "--bom",
                    str(bom),
                    "--out-json",
                    str(out_dir / "report.json"),
                    "--out-md",
                    str(out_dir / "report.md"),
                    "--out-sarif",
                    str(out_dir / "report.sarif.json"),
                    "--fail-on-high",
                ]
            )
            self.assertEqual(rc, 2)
            self.assertTrue((out_dir / "report.json").exists())
            self.assertTrue((out_dir / "report.md").exists())
            self.assertTrue((out_dir / "report.sarif.json").exists())
            sarif = json.loads((out_dir / "report.sarif.json").read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertIn("C4", rule_ids)

    def test_tribom_bench_24_cases_run_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bench_dir = Path(td) / "bench"
            cases = build_all(bench_dir)
            self.assertEqual(len(cases), 24)
            res = evaluate_suite(bench_dir)
            self.assertGreaterEqual(res["precision"], 0.90, f"Low precision: {res}")
            self.assertGreaterEqual(res["recall"], 0.90, f"Low recall: {res}")


if __name__ == "__main__":
    unittest.main()

# Stage 4: Analysis Output (`tribom-verify`)

Every verification run produces three deterministic, CI/CD-ready artifacts in the output directory:

- `report.json` — Machine-readable structured report including per-rule findings, `epistemic_status` (`AUTOMATED_CONFIRMED`, `MANUAL_REVIEW_REQUIRED`, `UNVERIFIABLE`), evidence paths, and compliance summaries (`NTIA`, `NIST_IR_8547`, `EU_CRA`, `EU_AI_ACT`).
- `report.md` — Human-readable executive summary and finding table suitable for PR comments and audit dossiers.
- `report.sarif.json` — SARIF 2.1.0 log compatible with GitHub Code Scanning, VS Code SARIF Viewer, and SafeIoT CI/CD gates.

See `4_analysis_output/tribom-verify/example_run/` for a committed reference output from `./pipeline_harness/tribom-verify/run.sh`.

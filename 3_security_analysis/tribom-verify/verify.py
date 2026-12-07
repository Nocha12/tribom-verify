#!/usr/bin/env python3
"""Stage 3 (Security Analysis): Unified & Cross-BOM Verification entry point."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tribom_verify.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())

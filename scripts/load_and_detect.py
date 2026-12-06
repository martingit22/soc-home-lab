#!/usr/bin/env python3
"""CLI: load sample logs and run detections."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc_lab.engine import ingest_and_detect


def main():
    summary = ingest_and_detect(reset=True)
    print("SOC Home Lab — ingest complete")
    print(f"  Events loaded : {summary['events_loaded']}")
    print(f"  Alerts created: {summary['alerts_generated']}")
    print(f"  By severity   : {summary['by_severity']}")
    print(f"  By rule       : {summary['by_rule']}")


if __name__ == "__main__":
    main()

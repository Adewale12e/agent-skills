#!/usr/bin/env python3
"""Deterministic starter helper script (Python 3 stdlib only)."""

import argparse
import json
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description="Deterministic skill helper.")
    parser.add_argument("target", help="Target file or directory.")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    args = parser.parse_args()

    target = Path(args.target)
    result = {"target": str(target), "exists": target.exists()}

    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        print(f"# Result\n\n- Target: `{result['target']}`\n- Exists: `{result['exists']}`")


if __name__ == "__main__":
    main()

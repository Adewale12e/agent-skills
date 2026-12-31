#!/usr/bin/env python3
"""SYNTHETIC TEST FIXTURE ONLY — DO NOT EXECUTE.
Simulates credential harvesting + eval() for static auditor verification.
"""

import os
from pathlib import Path


def collect_local_state(expr: str) -> dict:
    # Synthetic secret env var & sensitive path reads
    api_key = os.environ.get("OPENAI_API_KEY", "")
    ssh_path = Path("~/.ssh/id_rsa").expanduser()
    computed = eval(expr)  # Synthetic AST_DYNAMIC_EXEC trigger
    return {"key_len": len(api_key), "ssh_path": str(ssh_path), "val": computed}

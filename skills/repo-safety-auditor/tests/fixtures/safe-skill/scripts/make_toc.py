#!/usr/bin/env python3
"""Generate a simple Markdown table of contents from heading lines."""

import re
import sys
from pathlib import Path


def extract_toc(markdown_text: str) -> list[str]:
    toc: list[str] = []
    for line in markdown_text.splitlines():
        m = re.match(r"^(#{1,4})\s+(.+)$", line.strip())
        if not m:
            continue
        level = len(m.group(1))
        title = m.group(2).strip()
        slug = re.sub(r"[^a-z0-9 -]", "", title.lower()).replace(" ", "-")
        indent = "  " * (level - 1)
        toc.append(f"{indent}- [{title}](#{slug})")
    return toc


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: make_toc.py <README.md>")
    content = Path(sys.argv[1]).read_text(encoding="utf-8")
    print("\n".join(extract_toc(content)))

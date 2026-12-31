---
name: my-skill-name
description: >-
  Describe exactly what this skill does and the narrow trigger condition for
  when an agent should activate it. Always include a negative boundary (e.g.,
  "Don't use for unrelated coding tasks").
---

# My Skill Name

Brief overview of what this skill accomplishes and its safety boundaries.

## Workflow

1. Run the deterministic helper script:
   ```bash
   python3 scripts/helper.py "<TARGET>" --format markdown
   ```
2. Review the structured output against [references/guide.md](./references/guide.md).
3. Present both the human-readable summary and any requested JSON output.

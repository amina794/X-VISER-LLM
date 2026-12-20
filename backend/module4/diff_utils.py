"""
Module 4: LLM-Enhanced Patch Generation - Diff Generation
SRS Mockup M8: FR-M8.2 (side-by-side original/patch) and FR-M8.3 (diff
highlighting - green for additions, red for deletions). This module
only produces the diff DATA; the actual green/red rendering happens in
the frontend.
"""
import difflib
from typing import Dict, List


def generate_diff(original_text: str, patched_text: str) -> Dict:
    """
    Returns:
      {
        "unified": "<standard unified diff text, for a raw view / copy>",
        "changes": [
            {"type": "unchanged" | "added" | "removed", "content": "<line>"},
            ...
        ],
        "lines_added": int,
        "lines_removed": int,
      }
    `changes` is ordered for a line-by-line render (frontend maps type
    to green/red/plain), which is friendlier to a UI than a raw unified
    diff's +/- prefixes.
    """
    original_lines = original_text.splitlines()
    patched_lines = patched_text.splitlines()

    unified = "\n".join(
        difflib.unified_diff(
            original_lines, patched_lines,
            fromfile="original", tofile="patched", lineterm=""
        )
    )

    changes: List[Dict] = []
    lines_added = 0
    lines_removed = 0

    matcher = difflib.SequenceMatcher(None, original_lines, patched_lines)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for line in original_lines[i1:i2]:
                changes.append({"type": "unchanged", "content": line})
        elif tag == "delete":
            for line in original_lines[i1:i2]:
                changes.append({"type": "removed", "content": line})
                lines_removed += 1
        elif tag == "insert":
            for line in patched_lines[j1:j2]:
                changes.append({"type": "added", "content": line})
                lines_added += 1
        elif tag == "replace":
            for line in original_lines[i1:i2]:
                changes.append({"type": "removed", "content": line})
                lines_removed += 1
            for line in patched_lines[j1:j2]:
                changes.append({"type": "added", "content": line})
                lines_added += 1

    return {
        "unified": unified,
        "changes": changes,
        "lines_added": lines_added,
        "lines_removed": lines_removed,
    }

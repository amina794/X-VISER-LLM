"""
Module 5: Hybrid Patch Validation - Dimension 3
Dependency & Context Impact
------------------------------------------------------------------
Checks whether a patch changed the function's PUBLIC CONTRACT (name,
parameter count/types, return type) in a way that would break other
call sites in the same file - and whether any call sites even exist
to break. Deliberately lightweight (regex + brace/paren counting, no
full AST) reusing the same parsing style Module 3's harness_generator
already uses (_find_enclosing_function / _parse_params) for
consistency across the project, rather than pulling in a second
parsing approach.

This is intentionally conservative: it only FLAGS a risk, it never
claims certainty. A signature change with zero call sites elsewhere
in the file is low risk (nothing to break); a signature change WITH
existing call sites using the old shape is high risk (those call
sites would fail to compile / behave incorrectly).
"""
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

_BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))

from module3.harness_generator import _parse_params  # genuine reuse, not reimplemented

SIG_RE = re.compile(r'^\s*([\w\*]+(?:\s+[\w\*]+)*?)\s+(\w+)\s*\(([^)]*)\)\s*\{?\s*$')


def _extract_signature(function_text: str) -> Optional[Dict]:
    """Returns {"name", "return_type", "params": [(type, name), ...]} for
    the FIRST line of `function_text` that looks like a function
    signature (that's always line 0, since callers pass in exactly one
    function's text)."""
    for line in function_text.split("\n")[:3]:  # signature may wrap onto line 2 on rare multi-line declarations
        m = SIG_RE.match(line)
        if m:
            return {
                "name": m.group(2),
                "return_type": m.group(1).strip(),
                "params": _parse_params(m.group(3)),
            }
    return None


def _find_call_sites(full_source: str, function_name: str, exclude_range: Tuple[int, int]) -> List[int]:
    """Line numbers (1-indexed) elsewhere in the file that call
    `function_name(...)` - excluding the function's own definition
    range (a function calling itself recursively isn't an external
    dependent)."""
    call_re = re.compile(rf'\b{re.escape(function_name)}\s*\(')
    lines = full_source.split("\n")
    hits = []
    for i, line in enumerate(lines):
        line_no = i + 1
        if exclude_range[0] <= line_no <= exclude_range[1]:
            continue
        # skip the definition line pattern itself (return-type NAME( ... ) {)
        if SIG_RE.match(line) and SIG_RE.match(line).group(2) == function_name:
            continue
        if call_re.search(line):
            hits.append(line_no)
    return hits


def check_dependency_impact(full_source_before: str, full_source_after: str,
                             function_ctx: Dict) -> Dict:
    """
    `function_ctx` = {"name", "start_line", "end_line", "text"} of the
    ORIGINAL function (same shape context_extractor.extract_enclosing_
    function returns). Compares its signature against the patched
    version's signature (found by name in `full_source_after`) and
    checks for call sites in `full_source_before` that assume the old
    shape.

    Returns:
      {
        "available": bool,
        "signature_changed": bool | None,
        "param_count_before": int, "param_count_after": int,
        "return_type_changed": bool,
        "call_sites_found": int,
        "risk": "none" | "low" | "high",
        "details": [str, ...]
      }
    """
    details = []
    original_sig = _extract_signature(function_ctx.get("text", ""))
    if not original_sig:
        return {
            "available": False, "signature_changed": None, "param_count_before": None,
            "param_count_after": None, "return_type_changed": None, "call_sites_found": 0,
            "risk": "none", "details": ["Could not parse original function signature - skipped."],
        }

    func_name = original_sig["name"]

    # Find the SAME function by name in the patched full source (its
    # line numbers may have shifted if the patch added/removed lines
    # earlier in the file).
    patched_sig = None
    for line in full_source_after.split("\n"):
        m = SIG_RE.match(line)
        if m and m.group(2) == func_name:
            patched_sig = {
                "name": func_name, "return_type": m.group(1).strip(),
                "params": _parse_params(m.group(3)),
            }
            break

    if not patched_sig:
        return {
            "available": False, "signature_changed": None,
            "param_count_before": len(original_sig["params"]), "param_count_after": None,
            "return_type_changed": None, "call_sites_found": 0, "risk": "none",
            "details": [f"Could not locate '{func_name}' by name in the patched source (rare - patch may have "
                        f"renamed the function) - skipped."],
        }

    call_sites = _find_call_sites(
        full_source_before, func_name,
        (function_ctx.get("start_line", 1), function_ctx.get("end_line", 1)),
    )

    param_count_before = len(original_sig["params"])
    param_count_after = len(patched_sig["params"])
    return_type_changed = original_sig["return_type"] != patched_sig["return_type"]
    # Compare TYPES only (not param names - renaming a param is harmless).
    types_before = [t for t, _ in original_sig["params"]]
    types_after = [t for t, _ in patched_sig["params"]]
    types_changed = types_before != types_after
    signature_changed = return_type_changed or types_changed

    if signature_changed:
        if return_type_changed:
            details.append(f"Return type changed: {original_sig['return_type']} -> {patched_sig['return_type']}")
        if types_changed:
            details.append(f"Parameters changed: ({', '.join(types_before)}) -> ({', '.join(types_after)})")

    if signature_changed and call_sites:
        risk = "high"
        details.append(
            f"{len(call_sites)} existing call site(s) to {func_name}() elsewhere in the file "
            f"(lines {call_sites}) assume the OLD signature - this patch likely breaks them."
        )
    elif signature_changed and not call_sites:
        risk = "low"
        details.append(f"Signature changed, but no other call sites to {func_name}() found in this file - low regression risk.")
    else:
        risk = "none"
        details.append("Function signature unchanged - no dependency/contract impact.")

    return {
        "available": True,
        "signature_changed": signature_changed,
        "param_count_before": param_count_before,
        "param_count_after": param_count_after,
        "return_type_changed": return_type_changed,
        "call_sites_found": len(call_sites),
        "risk": risk,
        "details": details,
    }

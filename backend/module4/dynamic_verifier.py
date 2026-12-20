"""
Module 4: LLM-Enhanced Patch Generation - Dynamic (Symbolic) Verification
empirical_verifier.py's compile-check confirms a patch is valid C - it
says nothing about whether the vulnerability is actually gone. This adds
the strongest evidence available without building Module 5: it re-runs
REAL KLEE symbolic execution on the PATCHED function, using the exact
same harness-generation and execution machinery Module 3 already uses
for the original code (module3/harness_generator.py, klee_runner.py,
output_parser.py) - genuinely reused, not reimplemented here.

Honesty note on scope: this does NOT replay the original .ktest file -
Module 3 deletes its workspace (including the .ktest) right after
producing its result (see module3/service.py's cleanup_workspace call),
so that exact file no longer exists by the time Module 4 runs. Instead
this runs a FRESH KLEE exploration of the patched function. That is not
weaker evidence in principle - KLEE re-explores the reachable symbolic
state space of the new code from scratch, at the same rigor Module 3
used to confirm the original bug - but it is a genuinely different
verification act than "replay this one exact input", which is why this
module is explicit about what it actually does rather than implying a
direct replay.

Only runs when it can add real signal: skipped entirely (returns None)
if there's no patched code, harness generation fails because the patch
changed the function's shape too much for the same regex-based
extraction Module 3 uses, or Docker/KLEE itself is unavailable. A
missing dynamic signal must never block patch generation, and must
never be read as "verified safe" - only as "not checked".
"""
import sys
from pathlib import Path
from typing import Dict, Optional

# module3 lives beside module4, both directly under backend/
_BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))


def verify_dynamically(patched_full_source: str, vuln: Dict, is_cpp: bool,
                        max_time_seconds: int = 20) -> Optional[Dict]:
    """
    Runs a fresh KLEE symbolic execution on `patched_full_source` for the
    same vulnerability Module 3 originally flagged (same `vuln` dict
    shape: needs at least "line", "code", "function"). Returns:
      {"status": "Exploitable" | "Potential" | "Non-Exploitable", "notes": str}
    or None if this couldn't run at all - callers must treat None as
    "signal unavailable", never as a verdict either way.
    """
    try:
        from module3 import harness_generator, klee_runner, output_parser
    except Exception:
        return None

    try:
        harness_code, meta = harness_generator.generate_harness(patched_full_source, vuln, is_cpp=is_cpp)
    except Exception:
        # e.g. the patch changed the function's signature/shape enough
        # that the same regex-based extraction Module 3 uses can't
        # locate it the same way - not an error, just "can't check this
        # particular patch this way".
        return None

    workspace = None
    try:
        run_result = klee_runner.compile_and_run(
            harness_code,
            f"m4verify_L{vuln.get('line', 0)}",
            max_time_seconds=max_time_seconds,
            is_cpp=is_cpp,
        )
        workspace = run_result.get("workspace")
        if not run_result.get("success"):
            return None  # infra issue (Docker down, compile failed) - not a verdict on the patch

        parsed = output_parser.parse_klee_results(workspace, meta, klee_log=run_result.get("klee_log", ""))
        return {"status": parsed["exploitability_status"], "notes": parsed["analysis_notes"]}
    except Exception:
        return None
    finally:
        if workspace is not None:
            try:
                klee_runner.cleanup_workspace(workspace)
            except Exception:
                pass

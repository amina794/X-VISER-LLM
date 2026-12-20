"""
Module 3: Exploit Validation - KLEE Output Parser
--------------------------------------------------
Reads a completed KLEE output directory (klee-out/) and turns the raw
.err / .ktest files into the structured evidence shown in the UI
(Mockup M7): exploitability status, concrete input, symbolic variables.
"""
import re
from pathlib import Path

from .klee_runner import dump_ktest, native_replay

ERROR_TYPE_LABELS = {
    "ptr": "Out-of-bounds memory access",
    "free": "Invalid or double free",
    "abort": "Assertion / abort triggered",
    "overshift": "Undefined shift behaviour",
    "div": "Division by zero",
    "overflow": "Arithmetic overflow",
}


def _bytes_to_display(raw_bytes_repr):
    try:
        match = re.search(r"b'(.*)'", raw_bytes_repr)
        if not match:
            return raw_bytes_repr.strip()
        return match.group(1)
    except Exception:
        return raw_bytes_repr.strip()


def _parse_ktest_dump(dump_text):
    variables = []
    name = None
    size = None
    for line in dump_text.splitlines():
        name_match = re.search(r"name:\s*'([^']+)'", line)
        size_match = re.search(r"size:\s*(\d+)", line)
        data_match = re.search(r"data:\s*(.+)", line)

        if name_match:
            name = name_match.group(1)
        if size_match:
            size = int(size_match.group(1))
        if data_match and name:
            variables.append({
                "name": name,
                "size": size or 0,
                "value": _bytes_to_display(data_match.group(1)),
            })
            name, size = None, None
    return variables


def parse_klee_results(workspace, harness_meta, klee_log=""):
    """
    Inspects workspace/klee-out and returns a dict describing the outcome.
    """
    klee_out = Path(workspace) / "klee-out"
    reached = "VULN_LINE_REACHED" in klee_log
    execution_path = harness_meta.get("execution_path", [])
    is_cpp = harness_meta.get("is_cpp", False)

    if not klee_out.exists():
        return {
            "exploitability_status": "Potential",
            "confidence": 0.4,
            "concrete_input": None,
            "path_constraints": [],
            "symbolic_variables": [],
            "dynamic_test_result": None,
            "execution_path": execution_path,
            "analysis_notes": "KLEE did not produce a results directory; treat as inconclusive.",
        }

    err_files = sorted(klee_out.glob("*.err"))

    if not err_files:
        if reached:
            return {
                "exploitability_status": "Potential",
                "confidence": 0.55,
                "concrete_input": None,
                "path_constraints": [
                    "KLEE confirmed the vulnerable statement is reachable "
                    "with fully attacker-controlled (symbolic) input."
                ],
                "symbolic_variables": [],
                "dynamic_test_result": None,
                "execution_path": execution_path,
                "analysis_notes": (
                    "Symbolic execution reached the flagged line with symbolic "
                    "input, but KLEE's automatic checker does not natively "
                    "classify this vulnerability class as a crash. Manual or "
                    "dynamic confirmation is recommended before treating this "
                    "as confirmed-exploitable."
                ),
            }
        return {
            "exploitability_status": "Non-Exploitable",
            "confidence": 0.85,
            "concrete_input": None,
            "path_constraints": [],
            "symbolic_variables": [],
            "dynamic_test_result": None,
            "execution_path": execution_path,
            "analysis_notes": (
                "KLEE explored the reachable symbolic paths for this pattern and "
                "found no path that violates memory safety."
            ),
        }

    genuine_errors = [f for f in err_files if not f.name.endswith(".external.err")]
    err_file = genuine_errors[0] if genuine_errors else err_files[0]
    is_external_only = not genuine_errors

    err_suffix = err_file.suffixes[-2].lstrip(".") if len(err_file.suffixes) >= 2 else "unknown"
    err_label = ERROR_TYPE_LABELS.get(err_suffix, f"Runtime error ({err_suffix})")
    err_message = err_file.read_text(encoding="utf-8", errors="ignore").strip()

    if is_external_only:
        return {
            "exploitability_status": "Potential",
            "confidence": 0.5,
            "concrete_input": None,
            "path_constraints": [
                "KLEE reached the vulnerable statement but hit an unresolved "
                "external library call while exploring this path."
            ],
            "symbolic_variables": [],
            "dynamic_test_result": None,
            "execution_path": execution_path,
            "analysis_notes": (
                f"Inconclusive: KLEE could not fully resolve an external call "
                f"on this path ({err_message[:200]}), so this is not treated "
                f"as a confirmed exploit. Manual review recommended."
            ),
        }

    test_id = err_file.name.split(".")[0]
    ktest_file = f"{test_id}.ktest"

    concrete_input = None
    symbolic_variables = []

    if (klee_out / ktest_file).exists():
        dump_text = dump_ktest(Path(workspace), ktest_file)
        parsed_vars = _parse_ktest_dump(dump_text)

        for v in parsed_vars:
            symbolic_variables.append({
                "variable": v["name"],
                "type": f"byte[{v['size']}]",
                "constraints": f"concrete value assigned by KLEE ({v['size']} bytes)",
            })

        if parsed_vars:
            primary = parsed_vars[0]
            concrete_input = {
                "description": f"Input generated by KLEE to trigger: {err_label}",
                "length_bytes": primary["size"],
                "value": primary["value"],
                "generated_by": "KLEE Symbolic Execution Engine (STP solver)",
            }

    path_constraints = [
        f"Execution reached the vulnerable call with a value violating memory bounds",
        f"KLEE error class: {err_suffix}",
    ]

    dynamic_test_result = None
    if (klee_out / ktest_file).exists():
        try:
            dynamic_test_result = native_replay(Path(workspace), ktest_file, is_cpp=is_cpp)
        except Exception as e:
            dynamic_test_result = f"Dynamic replay could not run: {e}"

    return {
        "exploitability_status": "Exploitable",
        "confidence": 0.97,
        "concrete_input": concrete_input,
        "path_constraints": path_constraints,
        "symbolic_variables": symbolic_variables,
        "dynamic_test_result": dynamic_test_result,
        "execution_path": execution_path,
        "analysis_notes": f"{err_label}. KLEE detail: {err_message[:300]}",
    }

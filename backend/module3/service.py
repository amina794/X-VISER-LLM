"""
Module 3: Exploit Validation - Service Layer
----------------------------------------------
Ties together harness generation -> Docker/KLEE execution -> result parsing.
"""
from . import harness_generator
from . import klee_runner
from . import output_parser
from . import classifier


class Module3Service:
    def __init__(self):
        print("[Module3] Exploit Validation service ready (KLEE via Docker)")

    def validate_vulnerability(self, source_code: str, vuln: dict, scan_id: str, file_name: str = "") -> dict:
        """
        Runs exploit validation for a single vulnerability dict (as produced
        by Module 2). `file_name` (if given) is used to detect C vs C++.
        """
        vuln_id = f"VUL-{scan_id}-L{vuln.get('line')}"
        is_cpp = file_name.lower().endswith((".cpp", ".cc", ".cxx", ".hpp"))

        try:
            harness_code, meta = harness_generator.generate_harness(source_code, vuln, is_cpp=is_cpp)
        except Exception as e:
            fallback = classifier.static_fallback_result(vuln)
            fallback["analysis_notes"] = (
                f"Harness generation failed ({e}); showing a static estimate instead. "
                + fallback["analysis_notes"]
            )
            return self._build_result(vuln_id, vuln, fallback)

        workspace_name = f"{scan_id}_L{vuln.get('line')}"
        run_result = klee_runner.compile_and_run(harness_code, workspace_name, is_cpp=is_cpp)

        if not run_result["success"]:
            fallback = classifier.static_fallback_result(vuln)
            fallback["analysis_notes"] = (
                f"KLEE execution could not complete: {run_result['error']}. "
                f"Compile log: {run_result['compile_log'][:200]} "
                f"KLEE log: {run_result['klee_log'][:200]} | "
                + fallback["analysis_notes"]
            )
            return self._build_result(vuln_id, vuln, fallback)

        parsed = output_parser.parse_klee_results(
            run_result["workspace"], meta, klee_log=run_result["klee_log"]
        )
        klee_runner.cleanup_workspace(run_result["workspace"])

        if (
            parsed["exploitability_status"] == "Potential"
            and meta.get("uaf_static_pattern_confirmed")
        ):
            parsed = dict(parsed)
            parsed["exploitability_status"] = "Exploitable"
            parsed["confidence"] = 0.9
            parsed["path_constraints"] = parsed["path_constraints"] + [
                "Static confirmation: the freed pointer is dereferenced again "
                "later in the same function with no reassignment in between."
            ]
            parsed["analysis_notes"] = (
                "Confirmed exploitable via rule-based static pattern matching "
                "(free() followed by re-use of the same pointer, reachability "
                "confirmed by KLEE) rather than a direct KLEE runtime crash. "
                + parsed["analysis_notes"]
            )

        return self._build_result(vuln_id, vuln, parsed)

    def _build_result(self, vuln_id, vuln, parsed):
        return {
            "vulnerability_id": vuln_id,
            "file_line": vuln.get("line"),
            "vulnerability_type": vuln.get("vulnerability_type"),
            "exploitability_status": parsed["exploitability_status"],
            "confidence": parsed["confidence"],
            "concrete_input": parsed["concrete_input"],
            "path_constraints": parsed["path_constraints"],
            "symbolic_variables": parsed["symbolic_variables"],
            "dynamic_test_result": parsed.get("dynamic_test_result"),
            "execution_path": parsed.get("execution_path", []),
            "engine": "KLEE 3.2 Symbolic Execution",
            "analysis_notes": parsed["analysis_notes"],
        }


module3_service = Module3Service()

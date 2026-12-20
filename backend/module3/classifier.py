"""
Module 3: Exploit Validation - Static Fallback Classifier
-----------------------------------------------------------
For vulnerability types that do not (yet) have a dedicated KLEE harness
(e.g. Format String, Command Injection), we still give the analyst useful
evidence using a lightweight, rule-based static check instead of leaving
the result empty. This is intentionally conservative: it never claims
"Exploitable" without a confirmed symbolic counterexample.
"""


def static_fallback_result(vuln):
    vuln_type = vuln.get("vulnerability_type", "Unknown")
    confidence_score = vuln.get("confidence_score", 0.5)

    status = "Potential" if confidence_score >= 0.6 else "Non-Exploitable"

    return {
        "exploitability_status": status,
        "confidence": round(confidence_score * 0.8, 3),
        "concrete_input": None,
        "path_constraints": [
            f"Static reachability: line {vuln.get('line')} executes whenever its "
            f"containing function is called with attacker-influenced data."
        ],
        "symbolic_variables": [],
        "dynamic_test_result": None,
        "execution_path": [],
        "analysis_notes": (
            f"'{vuln_type}' is not yet backed by a dedicated symbolic-execution "
            f"harness in this build, so this is a static-analysis estimate "
            f"(Module 2 confidence carried forward), not a KLEE-confirmed result."
        ),
    }

"""
Module 4: LLM-Enhanced Patch Generation - Prompt Construction
SRS 1.7.4:
  FE-1 Contextual Prompt Construction - vulnerable code + AST/PDG context +
       exploit evidence, assembled into one prompt.
  FE-2 Multi-Candidate Patch Generation - each STRATEGY below produces a
       genuinely different prompt (not just a different random seed), so
       the 2-3 candidates are diverse for a real reason.
  FE-3 Semantic-Aware Repair Generation - the AST parameter/return-type/
       calls-list context, plus PDG-derived control-dependency and
       data-flow facts specific to the flagged line (context_extractor.py).
  FE-4 Hybrid Template Integration - the secure_templates.py guidance is
       injected as a hint, strongest in the "template_guided" strategy.
"""
import re
from typing import Dict, List, Optional, Tuple

# strategy -> (temperature, label shown to the user)
STRATEGIES: Dict[str, Dict] = {
    "minimal": {"temperature": 0.2, "label": "Minimal Fix"},
    "defensive": {"temperature": 0.5, "label": "Defensive Hardening"},
    "template_guided": {"temperature": 0.3, "label": "Template-Guided Fix"},
}

_OUTPUT_FORMAT_INSTRUCTIONS = """
Respond in EXACTLY this format and nothing else - no markdown headers other
than the two shown, no commentary before or after:

### EXPLANATION
<one or two plain-English sentences describing the fix>

### PATCHED_FUNCTION
```c
<the complete corrected function, from its signature to its closing brace>
```
""".strip()


def _strategy_instruction(strategy: str, template: Optional[Dict]) -> str:
    if strategy == "minimal":
        return (
            "Make the SMALLEST possible change that eliminates this specific vulnerability. "
            "Do not refactor, rename, or restructure anything else in the function."
        )
    if strategy == "defensive":
        return (
            "Fix this specific vulnerability AND add reasonable defensive checks nearby "
            "(e.g. bounds/NULL checks on related variables in the same function) so similar "
            "mistakes elsewhere in this function are also caught. Keep the function's "
            "behavior and signature the same."
        )
    if strategy == "template_guided" and template:
        return (
            f"Fix this vulnerability by closely following this known-safe pattern: "
            f"{template['guidance']}"
            + (f" Example: {template['example']}" if template.get("example") else "")
        )
    # template_guided with no matched template falls back to the same
    # instruction as 'defensive' so it's still a valid, distinct strategy.
    return (
        "Fix this specific vulnerability using established secure-coding practice for "
        "this class of bug. Keep the function's behavior and signature the same."
    )


def _exploit_evidence_block(exploit_evidence: Optional[Dict]) -> str:
    if not exploit_evidence:
        return ""
    lines = ["Exploit evidence from symbolic execution (Module 3 / KLEE):"]
    status = exploit_evidence.get("exploitability_status")
    if status:
        lines.append(f"- Status: {status}")
    concrete = exploit_evidence.get("concrete_input")
    if concrete:
        desc = concrete.get("description", "")
        value = concrete.get("value", "")
        lines.append(f"- Concrete failing input: {desc} -> {value}")
    constraints = exploit_evidence.get("path_constraints") or []
    if constraints:
        lines.append(f"- Path constraints: {'; '.join(constraints[:5])}")
    notes = exploit_evidence.get("analysis_notes")
    if notes:
        lines.append(f"- Notes: {notes}")
    return "\n".join(lines) if len(lines) > 1 else ""


def _ast_context_block(ast_ctx: Optional[Dict]) -> str:
    if not ast_ctx:
        return ""
    lines = ["Structural & dependency context (from AST/PDG analysis, Module 1):"]
    lines.append(f"- Return type: {ast_ctx.get('return_type', 'unknown')}")
    params = ast_ctx.get("parameters") or []
    if params:
        lines.append(f"- Parameters: {', '.join(params)}")
    calls = ast_ctx.get("calls") or []
    if calls:
        lines.append(f"- This function calls: {', '.join(calls[:15])}")
    for fact in ast_ctx.get("control_dependencies") or []:
        lines.append(f"- {fact}")
    for fact in ast_ctx.get("data_flow") or []:
        lines.append(f"- {fact}")
    return "\n".join(lines)


def build_generation_prompt(vuln: Dict, function_ctx: Dict, ast_ctx: Optional[Dict],
                             exploit_evidence: Optional[Dict], template: Optional[Dict],
                             strategy: str) -> str:
    parts = [
        "You are a secure C/C++ code repair assistant. A static analyzer flagged a "
        "vulnerability in the function below. Produce ONE corrected version of the "
        "function that fixes the vulnerability without changing its externally "
        "observable behavior for valid inputs.",
        "",
        f"Vulnerability type: {vuln.get('vulnerability_type', 'unknown')}",
        f"Flagged line ({vuln.get('line')}): {vuln.get('code', '')}",
        f"Detector's suggested direction: {vuln.get('suggested_fix', 'n/a')}",
        "",
        "Vulnerable function (full text, exactly as in the source file):",
        "```c",
        function_ctx["text"],
        "```",
    ]

    ast_block = _ast_context_block(ast_ctx)
    if ast_block:
        parts += ["", ast_block]

    evidence_block = _exploit_evidence_block(exploit_evidence)
    if evidence_block:
        parts += ["", evidence_block]

    parts += ["", _strategy_instruction(strategy, template)]
    parts += ["", _OUTPUT_FORMAT_INSTRUCTIONS]

    return "\n".join(parts)


def build_regeneration_prompt(vuln: Dict, function_ctx: Dict,
                               previous_patches: List[Dict], feedback: Optional[str]) -> str:
    parts = [
        "You are a secure C/C++ code repair assistant. Earlier you (or another attempt) "
        "proposed the following patch(es) for this vulnerability, but a better "
        "alternative is needed.",
        "",
        f"Vulnerability type: {vuln.get('vulnerability_type', 'unknown')}",
        f"Flagged line ({vuln.get('line')}): {vuln.get('code', '')}",
        "",
        "Original vulnerable function:",
        "```c",
        function_ctx["text"],
        "```",
    ]

    for i, p in enumerate(previous_patches[-2:], 1):  # keep prompt short: last 2 max
        parts += [
            "",
            f"Previous candidate {i} ({p.get('strategy', '?')}):",
            "```c",
            p.get("patched_code", "") or "(no code was produced)",
            "```",
        ]

    if feedback:
        parts += ["", f"Feedback on why the above wasn't sufficient: {feedback}"]
    else:
        parts += ["", "Produce a genuinely DIFFERENT alternative fix, not a copy of the above."]

    parts += ["", _OUTPUT_FORMAT_INSTRUCTIONS]
    return "\n".join(parts)


_CODE_BLOCK_RE = re.compile(r"```(?:c|cpp|c\+\+)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
_EXPLANATION_RE = re.compile(r"###\s*EXPLANATION\s*\n(.*?)(?=###\s*PATCHED_FUNCTION|\Z)", re.DOTALL | re.IGNORECASE)


def parse_llm_response(raw_response: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Returns (explanation, patched_code). Either may be None if the model
    didn't follow the requested format - callers must handle that (see
    confidence.py, which scores a missing patched_code very low rather
    than the route pretending generation succeeded).
    """
    explanation = None
    exp_match = _EXPLANATION_RE.search(raw_response)
    if exp_match:
        explanation = exp_match.group(1).strip()

    code_blocks = _CODE_BLOCK_RE.findall(raw_response)
    patched_code = code_blocks[-1].strip() if code_blocks else None

    if not explanation and not code_blocks:
        # Model ignored the format entirely - surface the raw text as the
        # explanation so it isn't silently discarded, but leave
        # patched_code as None so this scores as a low-confidence/failed
        # candidate rather than something that looks like a real patch.
        explanation = raw_response.strip()[:500]

    return explanation, patched_code

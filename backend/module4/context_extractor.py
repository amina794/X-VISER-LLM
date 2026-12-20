"""
Module 4: LLM-Enhanced Patch Generation - Context Extraction
SRS 1.7.4 FE-1 (Contextual Prompt Construction) and FE-3 (Semantic-Aware
Repair Generation): pulls the full enclosing function around the flagged
line, structural (AST-derived) facts about it - parameters, return type,
functions it calls - AND dependency (PDG-derived) facts specific to the
flagged line - what controls whether it executes, and where the
variables it touches were last defined - so the LLM sees the line in
its real structural and dependency context, not in isolation.

Both pieces deliberately reuse Module 1's real Clang-based ASTGenerator
and PDGBuilder (module1_code_representation/src/ast_generator.py,
pdg_builder.py) instead of re-implementing parsing/graph-building here,
so Module 4 builds on Module 1 rather than duplicating it. If any of
this fails for any reason (e.g. a file libclang can't parse), we
degrade gracefully to text-only context - a missing AST/PDG section
should never block patch generation.
"""
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional

# module1_code_representation lives beside backend/, not inside it:
# X-VISER/backend/module4/context_extractor.py -> X-VISER/module1_code_representation/src
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_MODULE1_SRC = _PROJECT_ROOT / "module1_code_representation" / "src"
if str(_MODULE1_SRC) not in sys.path:
    sys.path.insert(0, str(_MODULE1_SRC))

FUNC_SIGNATURE_RE = re.compile(
    r'^\s*(?:static\s+|inline\s+|const\s+)*'
    r'[A-Za-z_][A-Za-z0-9_ \*]*?\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{]*\)\s*\{?\s*$'
)


def extract_enclosing_function(source_code: str, target_line: int) -> Optional[Dict]:
    """
    Finds the function that contains `target_line` (1-indexed) using
    brace matching - no compiler needed, so this always works even if
    the file doesn't fully parse under Clang.

    Returns {"name", "start_line", "end_line", "text"} or None if no
    enclosing function is found (e.g. the flagged line is at file scope).
    """
    lines = source_code.split("\n")
    if target_line < 1 or target_line > len(lines):
        return None

    # Walk upward from the flagged line to find the nearest function
    # signature whose opening brace's matching close brace is AT or
    # AFTER the flagged line.
    for sig_line_idx in range(min(target_line, len(lines)) - 1, -1, -1):
        match = FUNC_SIGNATURE_RE.match(lines[sig_line_idx])
        if not match:
            continue

        func_name = match.group(1)
        if func_name in ("if", "for", "while", "switch", "return"):
            continue  # control-flow keywords can look like calls, skip them

        # Find the opening brace at/after the signature line.
        brace_start_idx = None
        depth = 0
        for i in range(sig_line_idx, len(lines)):
            if "{" in lines[i]:
                brace_start_idx = i
                break
        if brace_start_idx is None:
            continue

        depth = 0
        end_idx = None
        for i in range(sig_line_idx, len(lines)):
            depth += lines[i].count("{")
            depth -= lines[i].count("}")
            if depth == 0 and i >= brace_start_idx:
                end_idx = i
                break

        if end_idx is None or end_idx < target_line - 1:
            continue  # this function ends before the flagged line - not it

        if end_idx >= target_line - 1:
            return {
                "name": func_name,
                "start_line": sig_line_idx + 1,
                "end_line": end_idx + 1,
                "text": "\n".join(lines[sig_line_idx:end_idx + 1]),
            }

    return None


def extract_ast_and_pdg_context(file_path: str, function_name: str, target_line: int,
                                 func_start_line: int, func_end_line: int) -> Optional[Dict]:
    """
    Best-effort structural (AST) AND dependency (PDG) context for the
    flagged line, using Module 1's real Clang AST/PDG. Returns:
      {
        "return_type": str, "parameters": [...], "calls": [...],
        "control_dependencies": [...],   # what controls whether target_line runs
        "data_flow": [...],              # where target_line's variables were defined
      }
    or None on any failure (missing libclang, parse error, function not
    found, etc.) - callers must treat None as "no context available",
    not as an error. A PDG-specific failure still returns the AST parts
    - PDG is a bonus signal, never a blocker.
    """
    try:
        from ast_generator import ASTGenerator, CursorKind  # Module 1
    except Exception:
        return None

    try:
        generator = ASTGenerator(verbose=False)
        translation_unit = generator.parse_file(file_path)
        root = generator.traverse_ast(translation_unit.cursor)
        if not root:
            return None

        target = _find_function_node(root, function_name)
        if not target:
            return None

        parameters: List[str] = []
        calls: List[str] = []
        _collect_params_and_calls(target, parameters, calls)

        result: Dict = {
            "return_type": target.get("return_type") or "unknown",
            "parameters": parameters,
            "calls": sorted(set(calls)),
            "control_dependencies": [],
            "data_flow": [],
        }

        try:
            from pdg_builder import PDGBuilder  # Module 1
            source_lines = Path(file_path).read_text(encoding="utf-8", errors="ignore").split("\n")
            pdg = PDGBuilder(verbose=False).build_pdg(translation_unit, root)
            pdg_facts = _extract_pdg_facts(pdg, target_line, func_start_line, func_end_line, source_lines)
            if pdg_facts:
                result["control_dependencies"] = pdg_facts["control_dependencies"]
                result["data_flow"] = pdg_facts["data_flow"]
        except Exception:
            pass  # PDG is a bonus - AST-only result above is still returned

        return result
    except Exception:
        # Any Clang/AST failure degrades to "no context" rather than
        # blocking patch generation.
        return None


def _extract_pdg_facts(pdg, target_line: int, func_start: int, func_end: int,
                        source_lines: List[str]) -> Optional[Dict]:
    """
    Walks Module 1's PDG (networkx DiGraph, nodes carry 'line'/'type',
    edges carry 'type' in {CONTROL_FLOW, CONTROL_DEPENDENCE, DATA_FLOW,
    AST_CHILD}) to answer two questions about target_line specifically:
      1. control_dependencies: which enclosing if/for/while/switch
         construct(s) does it sit inside, walked outward through the
         whole nesting chain (not just the nearest one)?
      2. data_flow: for each variable referenced at target_line, where
         (which earlier line, within this function) was it last defined?
    Both are reduced to short human-readable strings with the real
    source line quoted, ready to drop straight into an LLM prompt.
    """
    control_facts: List[str] = []
    dataflow_facts: List[str] = []
    seen_control_lines = set()
    seen_vars = set()

    target_nodes = [n for n, d in pdg.nodes(data=True) if d.get("line") == target_line]

    for tn in target_nodes:
        # --- control dependency chain: nearest control node, then walk
        # outward via CONTROL_FLOW edges to surface the full nesting ---
        nearest_control = None
        for pred in pdg.predecessors(tn):
            edge = pdg.get_edge_data(pred, tn)
            if edge and edge.get("type") == "CONTROL_DEPENDENCE":
                nearest_control = pred
                break

        current = nearest_control
        while current is not None:
            cur_line = pdg.nodes[current].get("line")
            if cur_line and func_start <= cur_line <= func_end and cur_line not in seen_control_lines:
                seen_control_lines.add(cur_line)
                src_text = source_lines[cur_line - 1].strip() if 0 < cur_line <= len(source_lines) else ""
                control_facts.append(f"line {target_line} is nested inside the construct at line {cur_line}: `{src_text}`")
            next_control = None
            for pred in pdg.predecessors(current):
                edge = pdg.get_edge_data(pred, current)
                if edge and edge.get("type") == "CONTROL_FLOW":
                    next_control = pred
                    break
            current = next_control

        # --- data flow: where was this variable last defined? ---
        if pdg.nodes[tn].get("type") == "VAR_REF":
            var_name = pdg.nodes[tn].get("name")
            if var_name and var_name not in seen_vars:
                for pred in pdg.predecessors(tn):
                    edge = pdg.get_edge_data(pred, tn)
                    if edge and edge.get("type") == "DATA_FLOW":
                        def_line = pdg.nodes[pred].get("line")
                        if def_line and func_start <= def_line <= func_end:
                            seen_vars.add(var_name)
                            src_text = source_lines[def_line - 1].strip() if 0 < def_line <= len(source_lines) else ""
                            dataflow_facts.append(f"`{var_name}` is defined at line {def_line}: `{src_text}`")
                            break

    if not control_facts and not dataflow_facts:
        return None
    return {"control_dependencies": control_facts, "data_flow": dataflow_facts}


def _find_function_node(node: Dict, function_name: str) -> Optional[Dict]:
    if "FUNCTION_DECL" in node.get("kind", "") and node.get("spelling") == function_name:
        return node
    for child in node.get("children", []):
        found = _find_function_node(child, function_name)
        if found:
            return found
    return None


def _collect_params_and_calls(node: Dict, parameters: List[str], calls: List[str]) -> None:
    kind = node.get("kind", "")
    if "PARM_DECL" in kind:
        type_spelling = node.get("type_spelling") or "?"
        parameters.append(f"{type_spelling} {node.get('spelling', '')}".strip())
    elif "CALL_EXPR" in kind:
        called = node.get("called_function") or node.get("spelling")
        if called:
            calls.append(called)

    for child in node.get("children", []):
        _collect_params_and_calls(child, parameters, calls)

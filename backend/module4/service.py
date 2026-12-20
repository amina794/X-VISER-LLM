"""
Module 4: LLM-Enhanced Patch Generation - Orchestration Service
Wires together: context extraction (Module 1 AST reuse) -> secure
template lookup -> multi-strategy prompting -> local LLM (Ollama) ->
response parsing -> diff + confidence scoring -> in-memory storage.

Honesty note (mirrors Module 3's classifier philosophy): if Ollama is
unreachable or the model isn't pulled, this raises rather than
returning a fabricated patch - a fake "fix" is worse than no fix.
"""
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from .llm_client import OllamaClient, LLMUnavailableError, LLMGenerationError
from .context_extractor import extract_enclosing_function, extract_ast_and_pdg_context
from .secure_templates import get_template_for
from .prompt_builder import STRATEGIES, build_generation_prompt, build_regeneration_prompt, parse_llm_response
from .diff_utils import generate_diff
from .confidence import compute_confidence
from .empirical_verifier import reconstruct_patched_source, verify_compiles
from .dynamic_verifier import verify_dynamically

# Cap on how many OTHER known vulnerabilities in the same function get an
# extra KLEE cross-check per candidate, so a function with many findings
# can't blow up generation time unboundedly.
MAX_CROSS_CHECKS = 2


class Module4Service:
    def __init__(self):
        self.llm = OllamaClient()
        # scan_id -> vulnerability_index -> list[patch candidate dict]
        from persist import PersistentDict
        self.PATCHES: Dict[str, Dict[int, List[Dict]]] = PersistentDict("module4_patches")

    # -- helpers -----------------------------------------------------

    def _ensure_llm_available(self):
        if not self.llm.is_available():
            raise LLMUnavailableError(
                f"Ollama isn't reachable or '{self.llm.model}' isn't pulled. "
                f"Run 'ollama pull {self.llm.model}' and make sure Ollama is running."
            )

    def _find_other_vulns_in_function(self, all_vulns: List[Dict], primary_vuln: Dict,
                                       function_ctx: Dict) -> List[Dict]:
        """
        Filters Module 2's full vulnerability list down to OTHER findings
        (not the one being patched right now) whose line falls inside the
        function currently being patched. This is the "same function, but
        a different already-known bug" set - e.g. an unchecked malloc()
        at one line and a use-after-free a few lines later in the same
        function are two separate Module 2 findings, but a patch for one
        shouldn't get full marks while silently leaving the other broken.
        """
        start = function_ctx.get("start_line")
        end = function_ctx.get("end_line")
        if start is None or end is None:
            return []
        primary_line = primary_vuln.get("line")
        return [
            v for v in (all_vulns or [])
            if v.get("line") != primary_line and start <= (v.get("line") or -1) <= end
        ]

    def _match_confirmed_evidence(self, other_vulns: List[Dict],
                                   all_evidence: List[Dict]) -> List[Tuple[Dict, Dict]]:
        """Pairs each of `other_vulns` with its Module 3 evidence, keeping
        only ones Module 3 already confirmed Exploitable - an unconfirmed
        or never-validated finding has no baseline to compare a fix
        against, so there's nothing useful to cross-check there."""
        pairs = []
        for v in other_vulns:
            evidence = next(
                (e for e in (all_evidence or []) if e.get("file_line") == v.get("line")),
                None,
            )
            if evidence and evidence.get("exploitability_status") == "Exploitable":
                pairs.append((v, evidence))
        return pairs

    def _verify_patch(self, source_code: str, original_function_text: str, patched_code: Optional[str],
                       vuln: Dict, is_cpp: bool, exploit_evidence: Optional[Dict],
                       deep_verification: bool,
                       other_vulns_with_evidence: Optional[List[Tuple[Dict, Dict]]] = None) -> tuple:
        """
        Runs both empirical checks and returns (compile_result, dynamic_result).
        Compile verification always runs when the patch parsed (cheap,
        local, no Docker). Dynamic (KLEE) verification is opt-in via
        `deep_verification` - it adds real signal, but costs ~20s of
        Docker/KLEE time per run, so callers must explicitly ask for it.
        Even when asked for, it still only runs when the reconstructed
        file at least compiles.

        After checking the PRIMARY vulnerability (the one this patch was
        generated for), also cross-checks up to MAX_CROSS_CHECKS other
        ALREADY-CONFIRMED-exploitable vulnerabilities in the same
        function (other_vulns_with_evidence) - if any of those is STILL
        exploitable in the patched code, that overrides dynamic_result to
        "Exploitable" too, since leaving a known, confirmed bug in the
        same function untouched is just as disqualifying as not fixing
        the one this patch targeted.
        """
        if not patched_code:
            return None, None
        reconstructed = reconstruct_patched_source(source_code, original_function_text, patched_code)
        if reconstructed is None:
            return None, None

        compile_result = verify_compiles(reconstructed, is_cpp=is_cpp)
        compiled_ok = compile_result is None or compile_result.get("compiled") is not False

        dynamic_result = None
        attempted_dynamic = False
        if deep_verification and exploit_evidence and compiled_ok:
            attempted_dynamic = True
            dynamic_result = verify_dynamically(reconstructed, vuln, is_cpp=is_cpp)

        already_failed = dynamic_result is not None and dynamic_result.get("status") == "Exploitable"
        if deep_verification and compiled_ok and not already_failed:
            for other_vuln, _evidence in (other_vulns_with_evidence or [])[:MAX_CROSS_CHECKS]:
                attempted_dynamic = True
                extra = verify_dynamically(reconstructed, other_vuln, is_cpp=is_cpp)
                if extra and extra.get("status") == "Exploitable":
                    dynamic_result = {
                        "status": "Exploitable",
                        "notes": extra.get("notes", ""),
                        "cross_check_line": other_vuln.get("line"),
                    }
                    break

        if deep_verification and compiled_ok and not attempted_dynamic:
            # The user explicitly asked for deep verification, but there
            # was nothing to check it against - Module 3 hasn't confirmed
            # this vulnerability (or anything co-located) as exploitable
            # yet. Surfacing this explicitly beats silently returning None
            # indistinguishably from "deep_verification was off" - the
            # user should know to re-run Validation for the real signal.
            dynamic_result = {"status": "requested_no_evidence", "notes": ""}

        return compile_result, dynamic_result

    def _build_candidate(self, strategy: str, vuln: Dict, function_ctx: Dict,
                          ast_ctx: Optional[Dict], exploit_evidence: Optional[Dict],
                          template: Optional[Dict], source_code: str, is_cpp: bool,
                          deep_verification: bool, other_flagged_functions: Optional[set] = None,
                          other_vulns_with_evidence: Optional[List[Tuple[Dict, Dict]]] = None) -> Dict:
        temperature = STRATEGIES[strategy]["temperature"]
        prompt = build_generation_prompt(vuln, function_ctx, ast_ctx, exploit_evidence, template, strategy)

        try:
            raw = self.llm.generate(prompt, temperature=temperature)
            explanation, patched_code = parse_llm_response(raw)
        except (LLMUnavailableError, LLMGenerationError) as e:
            explanation, patched_code = f"Generation failed: {e}", None

        diff = None
        if patched_code:
            diff = generate_diff(function_ctx["text"], patched_code)

        compile_result, dynamic_result = self._verify_patch(
            source_code, function_ctx["text"], patched_code, vuln, is_cpp, exploit_evidence,
            deep_verification, other_vulns_with_evidence
        )
        conf = compute_confidence(function_ctx["text"], patched_code, vuln, template,
                                   compile_result, dynamic_result, other_flagged_functions)

        return {
            "patch_id": str(uuid.uuid4())[:8],
            "strategy": strategy,
            "strategy_label": STRATEGIES[strategy]["label"],
            "description": explanation or "(no explanation produced)",
            "original_code": function_ctx["text"],
            "patched_code": patched_code,
            "diff": diff,
            "confidence": conf["score"],
            "confidence_signals": conf["signals"],
            "compiles_cleanly": compile_result.get("compiled") if compile_result else None,
            "compile_errors": (compile_result.get("errors") or None) if compile_result else None,
            "dynamic_verification": dynamic_result.get("status") if dynamic_result else None,
            "template_used": template.get("matched_on") if template else None,
            "status": "pending",
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

    # -- public API ----------------------------------------------------

    def generate_patches(self, scan_id: str, vulnerability_index: int, vuln: Dict,
                          source_code: str, file_path: str,
                          exploit_evidence: Optional[Dict] = None,
                          deep_verification: bool = False,
                          all_vulns_in_scan: Optional[List[Dict]] = None,
                          all_exploit_evidence: Optional[List[Dict]] = None) -> Dict:
        self._ensure_llm_available()

        function_ctx = extract_enclosing_function(source_code, vuln.get("line", 1))
        if not function_ctx:
            # No enclosing function found (e.g. file-scope code) - fall
            # back to a small window of raw lines so generation can still
            # proceed, rather than failing outright.
            lines = source_code.split("\n")
            line = vuln.get("line", 1)
            start = max(0, line - 6)
            end = min(len(lines), line + 5)
            function_ctx = {
                "name": None,
                "start_line": start + 1,
                "end_line": end,
                "text": "\n".join(lines[start:end]),
            }

        ast_ctx = None
        if function_ctx.get("name"):
            ast_ctx = extract_ast_and_pdg_context(
                file_path, function_ctx["name"], vuln.get("line", 1),
                function_ctx["start_line"], function_ctx["end_line"],
            )

        template = get_template_for(vuln.get("code", ""), vuln.get("vulnerability_type", ""))
        is_cpp = file_path.lower().endswith((".cpp", ".cc", ".cxx", ".hpp"))

        other_vulns = self._find_other_vulns_in_function(all_vulns_in_scan or [], vuln, function_ctx)
        other_flagged_functions = {v.get("function") for v in other_vulns if v.get("function")}
        other_vulns_with_evidence = self._match_confirmed_evidence(other_vulns, all_exploit_evidence or [])
        print(f"[Module4] generate_patches: function lines {function_ctx.get('start_line')}-{function_ctx.get('end_line')}, "
              f"all_vulns_in_scan={len(all_vulns_in_scan or [])}, co-located other_vulns={[(v.get('line'), v.get('function')) for v in other_vulns]}, "
              f"other_flagged_functions={other_flagged_functions}, confirmed-for-cross-check={[v.get('line') for v, e in other_vulns_with_evidence]}")

        candidates = [
            self._build_candidate(strategy, vuln, function_ctx, ast_ctx, exploit_evidence,
                                   template, source_code, is_cpp, deep_verification,
                                   other_flagged_functions, other_vulns_with_evidence)
            for strategy in STRATEGIES
        ]

        self.PATCHES.setdefault(scan_id, {})[vulnerability_index] = candidates

        return {
            "scan_id": scan_id,
            "vulnerability_index": vulnerability_index,
            "vulnerability_type": vuln.get("vulnerability_type", "unknown"),
            "file_line": vuln.get("line"),
            "function_name": function_ctx.get("name"),
            "llm_model": self.llm.model,
            "candidates": candidates,
        }

    def regenerate_patches(self, scan_id: str, vulnerability_index: int, vuln: Dict,
                            source_code: str, file_path: str, feedback: Optional[str] = None,
                            exploit_evidence: Optional[Dict] = None,
                            deep_verification: bool = False,
                            all_vulns_in_scan: Optional[List[Dict]] = None,
                            all_exploit_evidence: Optional[List[Dict]] = None) -> Dict:
        self._ensure_llm_available()

        existing = self.PATCHES.get(scan_id, {}).get(vulnerability_index)
        if not existing:
            raise ValueError("No existing patches to regenerate from - call generate first.")

        function_ctx = extract_enclosing_function(source_code, vuln.get("line", 1))
        if not function_ctx:
            function_ctx = {"name": None, "text": existing[0]["original_code"]}

        prompt = build_regeneration_prompt(vuln, function_ctx, existing, feedback)
        temperature = 0.6  # deliberately higher: we explicitly want something different

        try:
            raw = self.llm.generate(prompt, temperature=temperature)
            explanation, patched_code = parse_llm_response(raw)
        except (LLMUnavailableError, LLMGenerationError) as e:
            explanation, patched_code = f"Generation failed: {e}", None

        template = get_template_for(vuln.get("code", ""), vuln.get("vulnerability_type", ""))
        diff = generate_diff(function_ctx["text"], patched_code) if patched_code else None
        is_cpp = file_path.lower().endswith((".cpp", ".cc", ".cxx", ".hpp"))

        other_vulns = self._find_other_vulns_in_function(all_vulns_in_scan or [], vuln, function_ctx)
        other_flagged_functions = {v.get("function") for v in other_vulns if v.get("function")}
        other_vulns_with_evidence = self._match_confirmed_evidence(other_vulns, all_exploit_evidence or [])
        print(f"[Module4] regenerate_patches: function lines {function_ctx.get('start_line')}-{function_ctx.get('end_line')}, "
              f"all_vulns_in_scan={len(all_vulns_in_scan or [])}, co-located other_vulns={[(v.get('line'), v.get('function')) for v in other_vulns]}, "
              f"other_flagged_functions={other_flagged_functions}, confirmed-for-cross-check={[v.get('line') for v, e in other_vulns_with_evidence]}")

        compile_result, dynamic_result = self._verify_patch(
            source_code, function_ctx["text"], patched_code, vuln, is_cpp, exploit_evidence,
            deep_verification, other_vulns_with_evidence
        )
        conf = compute_confidence(function_ctx["text"], patched_code, vuln, template,
                                   compile_result, dynamic_result, other_flagged_functions)

        new_candidate = {
            "patch_id": str(uuid.uuid4())[:8],
            "strategy": "refined",
            "strategy_label": "Refined (regenerated)",
            "description": explanation or "(no explanation produced)",
            "original_code": function_ctx["text"],
            "patched_code": patched_code,
            "diff": diff,
            "confidence": conf["score"],
            "confidence_signals": conf["signals"],
            "compiles_cleanly": compile_result.get("compiled") if compile_result else None,
            "compile_errors": (compile_result.get("errors") or None) if compile_result else None,
            "dynamic_verification": dynamic_result.get("status") if dynamic_result else None,
            "template_used": template.get("matched_on") if template else None,
            "status": "pending",
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

        self.PATCHES[scan_id][vulnerability_index].append(new_candidate)

        return {
            "scan_id": scan_id,
            "vulnerability_index": vulnerability_index,
            "vulnerability_type": vuln.get("vulnerability_type", "unknown"),
            "file_line": vuln.get("line"),
            "function_name": function_ctx.get("name"),
            "llm_model": self.llm.model,
            "candidates": self.PATCHES[scan_id][vulnerability_index],
        }

    def set_patch_status(self, scan_id: str, vulnerability_index: int, patch_id: str, status: str) -> Dict:
        candidates = self.PATCHES.get(scan_id, {}).get(vulnerability_index)
        if not candidates:
            raise KeyError("No patches found for that scan/vulnerability.")

        target = next((c for c in candidates if c["patch_id"] == patch_id), None)
        if not target:
            raise KeyError(f"Patch '{patch_id}' not found.")

        if status == "accepted":
            # Only one candidate can be THE accepted fix for a given
            # vulnerability - accepting a new one supersedes any previous
            # accept. Reset to "pending" rather than "rejected": the user
            # didn't reject that patch, they just chose a different one.
            for c in candidates:
                if c["patch_id"] != patch_id and c["status"] == "accepted":
                    c["status"] = "pending"

        target["status"] = status
        return {
            "scan_id": scan_id,
            "vulnerability_index": vulnerability_index,
            "patch_id": patch_id,
            "status": status,
            # Full list, not just the one patch - the accept side-effect
            # above changes OTHER candidates too, and the caller needs to
            # see that to keep its own state in sync.
            "candidates": candidates,
        }

    def get_patches(self, scan_id: str) -> Dict[int, List[Dict]]:
        return self.PATCHES.get(scan_id, {})


module4_service = Module4Service()

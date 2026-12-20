"""
Module 5: Hybrid Patch Validation - Orchestration Service
Wires together all 5 dimensions:
  1. Syntax & AST Correctness      -> reuses module4/empirical_verifier.py
  2. Graph-Based Semantic Analysis -> module5/semantic_checker.py (reuses Module 2)
  3. Dependency & Context Impact   -> module5/dependency_checker.py (new)
  4. Symbolic Execution Verification -> reuses module4/dynamic_verifier.py (KLEE)
  5. Dynamic Testing / Fuzz Validation -> module5/fuzz_checker.py (new)

...then feeds the resulting 7-dim feature vector (dims 1-5 + Module 4's
existing heuristic confidence as a 6th prior + semantic-confidence-drop
as a 7th granular signal) into the trained FFIPN network for a single
trustworthiness score, per the SRS.

Dimensions 1 and 4 are NOT recomputed if the accepted candidate already
has them (module4/service.py runs compile-check always, and KLEE when
deep_verification was on) - recomputing would just waste ~20s of
Docker time for signal we already have. They're only computed fresh
here if missing.
"""
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

_BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))

from module4.service import module4_service
from module4.context_extractor import extract_enclosing_function
from module4.empirical_verifier import reconstruct_patched_source, verify_compiles
from module4.dynamic_verifier import verify_dynamically

from .semantic_checker import check_semantic_fix
from .dependency_checker import check_dependency_impact
from .fuzz_checker import run_fuzz_check
from .ffipn_model import ffipn_scorer, FEATURE_NAMES

_LOG_PATH = _BACKEND_ROOT / "data" / "ffipn_training_log.jsonl"

DIMENSION_LABELS = {
    "syntax": "Syntax & AST Correctness",
    "semantic": "Graph-Based Semantic Analysis",
    "dependency": "Dependency & Context Impact",
    "symbolic": "Symbolic Execution Verification",
    "fuzz": "Dynamic Testing / Fuzz Validation",
}


class Module5Service:
    def __init__(self):
        # scan_id -> vulnerability_index -> patch_id -> result dict
        self.RESULTS: Dict[str, Dict[int, Dict[str, Dict]]] = {}

    def _get_candidate(self, scan_id: str, vulnerability_index: int, patch_id: str) -> Dict:
        candidates = module4_service.PATCHES.get(scan_id, {}).get(vulnerability_index)
        if not candidates:
            raise KeyError(f"No patches found for scan '{scan_id}' vuln #{vulnerability_index}. Generate patches first.")
        target = next((c for c in candidates if c["patch_id"] == patch_id), None)
        if not target:
            raise KeyError(f"Patch '{patch_id}' not found.")
        if not target.get("patched_code"):
            raise ValueError("This candidate has no patched_code (generation failed) - nothing to validate.")
        return target

    def _dim1_syntax(self, candidate: Dict, reconstructed: Optional[str], is_cpp: bool) -> Dict:
        if candidate.get("compiles_cleanly") is not None:
            compiled = candidate["compiles_cleanly"]
            errors = candidate.get("compile_errors") or []
            details = errors[:5] if errors else [f"Reused Module 4's existing compile-check result: compiled={compiled}."]
            return {
                "score": 1.0 if compiled else 0.0,
                "status": "Compiled cleanly" if compiled else "Compile failed",
                "available": True,
                "details": details,
            }
        if not reconstructed:
            return {"score": 0.5, "status": "Unavailable", "available": False,
                    "details": ["Could not reconstruct full patched source to compile-check."]}
        result = verify_compiles(reconstructed, is_cpp=is_cpp)
        compiled = result.get("compiled")
        if compiled is None:
            return {"score": 0.5, "status": "Unavailable", "available": False, "details": [result.get("raw_output", "")]}
        return {
            "score": 1.0 if compiled else 0.0,
            "status": "Compiled cleanly" if compiled else "Compile failed",
            "available": True,
            "details": (result.get("errors") or [])[:5] or ["No compiler errors."],
        }

    def _dim4_symbolic(self, candidate: Dict, reconstructed: Optional[str], vuln: Dict, is_cpp: bool) -> Dict:
        existing = candidate.get("dynamic_verification")
        if existing and existing != "requested_no_evidence":
            score = 1.0 if existing in ("Non-Exploitable", "Potential") else 0.0
            return {
                "score": score,
                "status": f"KLEE (reused from Module 4): {existing}",
                "available": True,
                "details": [f"Reused Module 4's existing KLEE re-run result for this candidate: {existing}."],
            }
        if not reconstructed:
            return {"score": 0.5, "status": "Unavailable", "available": False,
                     "details": ["Could not reconstruct full patched source to run KLEE."]}
        result = verify_dynamically(reconstructed, vuln, is_cpp=is_cpp)
        if result is None:
            return {"score": 0.5, "status": "Unavailable", "available": False,
                     "details": ["KLEE re-run could not be attempted (Docker unavailable, or the patch changed the "
                                 "function's shape too much for harness extraction)."]}
        status = result.get("status")
        score = 1.0 if status in ("Non-Exploitable", "Potential") else 0.0
        return {"score": score, "status": f"KLEE: {status}", "available": True,
                "details": [result.get("notes", "")]}

    def _dim2_semantic(self, candidate: Dict, vuln: Dict) -> Dict:
        r = check_semantic_fix(candidate["patched_code"], vuln)
        if not r["available"]:
            return {"score": 0.5, "conf_drop": 0.5, "status": "Unavailable", "available": False,
                    "details": [r.get("error", "Module 2 re-detection unavailable.")]}
        score = 0.0 if r["still_vulnerable"] else 1.0
        return {
            "score": score,
            "conf_drop": r["confidence_drop"],
            "status": "Still flagged by Module 2" if r["still_vulnerable"] else "No longer flagged by Module 2",
            "available": True,
            "details": [
                f"Original detection confidence: {r['original_confidence']:.2f} -> "
                f"patched: {r['patched_confidence']:.2f} (drop: {r['confidence_drop']:.2f})"
            ],
        }

    def _dim3_dependency(self, source_before: str, reconstructed: Optional[str], function_ctx: Dict) -> Dict:
        if not reconstructed:
            return {"score": 0.5, "status": "Unavailable", "available": False,
                    "details": ["Could not reconstruct full patched source to check call sites."]}
        r = check_dependency_impact(source_before, reconstructed, function_ctx)
        if not r["available"]:
            return {"score": 0.5, "status": "Unavailable", "available": False, "details": r["details"]}
        score = {"none": 1.0, "low": 0.6, "high": 0.0}[r["risk"]]
        return {"score": score, "status": f"Risk: {r['risk']}", "available": True, "details": r["details"]}

    def _dim5_fuzz(self, reconstructed: Optional[str], function_ctx: Dict, patched_code: str,
                   is_cpp: bool, run_fuzz: bool, iterations: int) -> Dict:
        if not run_fuzz:
            return {"score": 0.5, "status": "Skipped (opt-out)", "available": False, "details": ["Fuzzing was disabled for this run."]}
        if not reconstructed:
            return {"score": 0.5, "status": "Unavailable", "available": False,
                    "details": ["Could not reconstruct full patched source to fuzz."]}
        patched_ctx = {"name": function_ctx.get("name"), "text": patched_code}
        r = run_fuzz_check(reconstructed, patched_ctx, is_cpp=is_cpp, iterations=iterations)
        if not r["available"]:
            return {"score": 0.5, "status": "Unavailable", "available": False, "details": r["details"]}
        status = "Hung/timeout" if r["hung"] else ("Crashed" if r["crashed"] else "Stable")
        return {"score": r["stability_score"], "status": status, "available": True, "details": r["details"]}

    def validate_patch(self, scan_id: str, vulnerability_index: int, patch_id: str,
                        vuln: Dict, source_code: str, is_cpp: bool = False,
                        run_fuzz: bool = True, fuzz_iterations: int = 200) -> Dict:
        candidate = self._get_candidate(scan_id, vulnerability_index, patch_id)

        function_ctx = extract_enclosing_function(source_code, vuln.get("line", 1))
        if not function_ctx:
            function_ctx = {"name": None, "start_line": 1, "end_line": 1, "text": candidate["original_code"]}

        reconstructed = reconstruct_patched_source(source_code, function_ctx["text"], candidate["patched_code"]) \
            if function_ctx.get("text") else None

        # The 5 dimensions are independent given `reconstructed` (computed
        # once above), so run them concurrently instead of one-after-
        # another. d1 (compile) and d4 (KLEE/Docker) and d5 (fuzz compile
        # + execute) are the slow, subprocess-bound ones - overlapping
        # them is where the real time savings come from. This does NOT
        # touch the LLM/model at all, only how Module 5's own checks are
        # scheduled.
        with ThreadPoolExecutor(max_workers=5) as pool:
            f1 = pool.submit(self._dim1_syntax, candidate, reconstructed, is_cpp)
            f4 = pool.submit(self._dim4_symbolic, candidate, reconstructed, vuln, is_cpp)
            f2 = pool.submit(self._dim2_semantic, candidate, vuln)
            f3 = pool.submit(self._dim3_dependency, source_code, reconstructed, function_ctx)
            f5 = pool.submit(self._dim5_fuzz, reconstructed, function_ctx, candidate["patched_code"], is_cpp, run_fuzz, fuzz_iterations)
            d1, d4, d2, d3, d5 = f1.result(), f4.result(), f2.result(), f3.result(), f5.result()

        heuristic_conf = (candidate.get("confidence") or 50) / 100.0

        feature_vector = [
            d1["score"],            # compiles
            d4["score"],            # klee_dynamic
            d2["score"],            # semantic_fixed
            d2.get("conf_drop", 0.5),  # semantic_conf_drop
            d3["score"],            # dependency_safe
            d5["score"],            # fuzz_stability
            heuristic_conf,          # heuristic_confidence
        ]

        trust = ffipn_scorer.score(feature_vector) * 100
        trust = round(max(0.0, min(100.0, trust)), 1)

        if trust >= 70:
            verdict = "Trustworthy"
        elif trust >= 40:
            verdict = "Needs Review"
        else:
            verdict = "Reject"

        dimensions = {
            "syntax": {"name": DIMENSION_LABELS["syntax"], **{k: v for k, v in d1.items()}},
            "semantic": {"name": DIMENSION_LABELS["semantic"], "score": d2["score"], "status": d2["status"],
                         "available": d2["available"], "details": d2["details"]},
            "dependency": {"name": DIMENSION_LABELS["dependency"], **{k: v for k, v in d3.items()}},
            "symbolic": {"name": DIMENSION_LABELS["symbolic"], **{k: v for k, v in d4.items()}},
            "fuzz": {"name": DIMENSION_LABELS["fuzz"], **{k: v for k, v in d5.items()}},
        }

        refinement_feedback = None
        if verdict != "Trustworthy":
            weak = sorted(dimensions.items(), key=lambda kv: kv[1]["score"])[:2]
            parts = [f"{d['name']}: {d['status']} - {'; '.join(d['details'][:1])}" for _, d in weak]
            refinement_feedback = "FFIPN validation flagged issues - " + " | ".join(parts)

        result = {
            "scan_id": scan_id,
            "vulnerability_index": vulnerability_index,
            "patch_id": patch_id,
            "trust_score": trust,
            "verdict": verdict,
            "dimensions": dimensions,
            "feature_vector": feature_vector,
            "feature_names": FEATURE_NAMES,
            "refinement_feedback": refinement_feedback,
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
        }

        self.RESULTS.setdefault(scan_id, {}).setdefault(vulnerability_index, {})[patch_id] = result
        self._log_for_training(result)
        return result

    def _log_for_training(self, result: Dict):
        """Appends an UNLABELED row to data/ffipn_training_log.jsonl -
        see train_ffipn.py's docstring for how to turn these into real
        training data over time."""
        try:
            _LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
            row = {
                "scan_id": result["scan_id"], "vulnerability_index": result["vulnerability_index"],
                "patch_id": result["patch_id"], "feature_vector": result["feature_vector"],
                "trust_score": result["trust_score"], "verdict": result["verdict"],
                "label": None,  # fill in 1/0 by hand (or from Juliet/Devign ground truth) before retraining
                "logged_at": result["evaluated_at"],
            }
            with open(_LOG_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(row) + "\n")
        except Exception as e:
            print(f"[Module5] Could not write training log: {e}")

    def get_result(self, scan_id: str, vulnerability_index: int, patch_id: str) -> Optional[Dict]:
        return self.RESULTS.get(scan_id, {}).get(vulnerability_index, {}).get(patch_id)

    def get_all_for_scan(self, scan_id: str) -> Dict:
        return self.RESULTS.get(scan_id, {})


module5_service = Module5Service()

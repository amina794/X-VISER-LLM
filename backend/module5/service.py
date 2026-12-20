"""
Module 5: Hybrid Patch Validation - Orchestration Service
Wires together all 5 dimensions:
  1. Syntax & AST Correctness      -> reuses module4/empirical_verifier.py
  2. Graph-Based Semantic Analysis -> module5/semantic_checker.py (reuses Module 2;
                                       also now flags a NEW vulnerability type introduced
                                       by the patch, see semantic_checker.py)
  3. Dependency & Context Impact   -> module5/dependency_checker.py (new)
  4. Symbolic Execution Verification -> reuses module4/dynamic_verifier.py (KLEE)
  5. Dynamic Testing / Fuzz Validation -> module5/fuzz_checker.py (new)

...then feeds the resulting 14-dim feature vector (dims 1-5 + Module 4's
existing heuristic confidence as a 6th prior + semantic-confidence-drop
as a 7th granular signal + no_new_vulnerability as an 8th safety signal
+ 6 availability flags telling the network which checks were actually
measured vs. defaulted) into the trained FFIPN network for a single
trustworthiness score, per the SRS.

Dimensions 1 and 4 are NOT recomputed if the accepted candidate already
has them (module4/service.py runs compile-check always, and KLEE when
deep_verification was on) - recomputing would just waste ~20s of
Docker time for signal we already have. They're only computed fresh
here if missing.

SAFETY OVERRIDE: a patch that Module 2's re-scan shows introduces a
DIFFERENT vulnerability type than the one it was meant to fix is
force-verdicted "Reject" regardless of what the learned FFIPN network
outputs - this must not depend on how well-trained the network happens
to be at any given moment (see validate_patch below).

REFINEMENT CAP: MAX_REFINEMENT_ATTEMPTS limits how many times the
"Send back for refinement" loop will keep recommending itself for the
same vulnerability, so a patch the LLM genuinely can't fix doesn't
burn LLM calls forever with no progress signal to the user.
"""
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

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

# See module docstring. NOTE: this is counted as
# len(candidates for this vuln) - 1, which is an approximation - if
# Module 4's initial generation ever produces MORE than one candidate
# at once (multi-candidate generation per the SRS), that initial batch
# would count as extra "attempts" even though no refinement happened
# yet. Tighten this by having module4/service.py tag each candidate
# with an explicit `generation_round` or `is_refinement` field instead
# of inferring it from list length, if that turns out to matter.
MAX_REFINEMENT_ATTEMPTS = 3


class Module5Service:
    def __init__(self):
        # scan_id -> vulnerability_index -> patch_id -> result dict
        from persist import PersistentDict
        self.RESULTS: Dict[str, Dict[int, Dict[str, Dict]]] = PersistentDict("module5_results")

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

    def _refinement_attempts(self, scan_id: str, vulnerability_index: int) -> int:
        candidates = module4_service.PATCHES.get(scan_id, {}).get(vulnerability_index) or []
        return max(0, len(candidates) - 1)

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
            return {
                "score": 0.5, "conf_drop": 0.5, "no_new_vuln": 0.5,
                "status": "Unavailable", "available": False,
                "details": [r.get("error", "Module 2 re-detection unavailable.")],
            }

        base_score = 0.0 if r["still_vulnerable"] else 1.0
        new_vuln_found = r["new_vulnerability_found"]
        no_new_vuln_score = 0.0 if new_vuln_found else 1.0

        details = [
            f"Original detection confidence: {r['original_confidence']:.2f} -> "
            f"patched: {r['patched_confidence']:.2f} (drop: {r['confidence_drop']:.2f})"
        ]

        if new_vuln_found:
            new_types = sorted({f.get("vulnerability_type", "unknown") for f in r["new_vulnerabilities"]})
            details.append(
                f"\u26a0 Patch appears to introduce a NEW vulnerability type not present before: "
                f"{', '.join(new_types)}."
            )
            # Hard override at the dimension level too: a patch that
            # trades one bug for a different one is never a good
            # semantic outcome, regardless of whether the ORIGINAL bug
            # was fixed - so this dimension reflects the worse of the
            # two outcomes, not just the original-type check.
            effective_score = 0.0
            status = "New vulnerability introduced"
        else:
            effective_score = base_score
            status = "Still flagged by Module 2" if r["still_vulnerable"] else "No longer flagged by Module 2"

        return {
            "score": effective_score,
            "conf_drop": r["confidence_drop"],
            "no_new_vuln": no_new_vuln_score,
            "status": status,
            "available": True,
            "details": details,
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

        with ThreadPoolExecutor(max_workers=5) as pool:
            f1 = pool.submit(self._dim1_syntax, candidate, reconstructed, is_cpp)
            f4 = pool.submit(self._dim4_symbolic, candidate, reconstructed, vuln, is_cpp)
            f2 = pool.submit(self._dim2_semantic, candidate, vuln)
            f3 = pool.submit(self._dim3_dependency, source_code, reconstructed, function_ctx)
            f5 = pool.submit(self._dim5_fuzz, reconstructed, function_ctx, candidate["patched_code"], is_cpp, run_fuzz, fuzz_iterations)
            d1, d4, d2, d3, d5 = f1.result(), f4.result(), f2.result(), f3.result(), f5.result()

        heuristic_conf = (candidate.get("confidence") or 50) / 100.0

        feature_vector = [
            d1["score"],               # 0  compiles
            d4["score"],               # 1  klee_dynamic
            d2["score"],               # 2  semantic_fixed
            d2.get("conf_drop", 0.5),  # 3  semantic_conf_drop
            d3["score"],               # 4  dependency_safe
            d5["score"],               # 5  fuzz_stability
            heuristic_conf,            # 6  heuristic_confidence
            d2.get("no_new_vuln", 0.5),  # 7  no_new_vulnerability
            1.0 if d1["available"] else 0.0,  # 8  compiles_available
            1.0 if d4["available"] else 0.0,  # 9  klee_available
            1.0 if d2["available"] else 0.0,  # 10 semantic_available
            1.0 if d3["available"] else 0.0,  # 11 dependency_available
            1.0 if d5["available"] else 0.0,  # 12 fuzz_available
            1.0 if d2["available"] else 0.0,  # 13 new_vuln_check_available (same re-scan as semantic)
        ]

        trust = ffipn_scorer.score(feature_vector) * 100
        trust = round(max(0.0, min(100.0, trust)), 1)

        new_vuln_introduced = bool(d2.get("available") and d2.get("no_new_vuln") == 0.0)
        # A genuine crash/hang isn't a probabilistic signal to be
        # weighed against the others by a network trained on very
        # little real data - it's DIRECT empirical evidence of a fault
        # (fuzz_checker.py actually ran the patched function and it
        # broke). With only 24 real logged runs (0 labeled at the time
        # this was written), the trained network under-penalizes this
        # rare "everything else looks perfect but it crashes" pattern -
        # observed in practice: feature_vector [1,1,1,1,1,0.05,0.95,...]
        # (a real crash after 10/200 calls) still scored 100/Trustworthy.
        # This override doesn't replace the network - it puts a ceiling
        # on how confident FFIPN is allowed to be when its OWN empirical
        # check demonstrably failed, until enough labeled real crashes
        # exist for the network to have learned this reliably itself.
        fuzz_crashed = bool(d5.get("available")) and d5.get("status") in ("Crashed", "Hung/timeout")

        if trust >= 70:
            verdict = "Trustworthy"
        elif trust >= 40:
            verdict = "Needs Review"
        else:
            verdict = "Reject"

        # SAFETY OVERRIDE (see module docstring): a patch that measurably
        # introduces a NEW vulnerability type is never "Trustworthy",
        # no matter what the learned network's raw score says.
        if new_vuln_introduced:
            verdict = "Reject"
            trust = min(trust, 15.0)
        elif fuzz_crashed and verdict == "Trustworthy":
            # Demonstrated crash means "safe to deploy" cannot stand -
            # push it down to at least Needs Review, not necessarily
            # all the way to Reject (a single fuzz-found edge case
            # among otherwise-clean results still deserves a human
            # look, not an automatic hard reject).
            verdict = "Needs Review"
            trust = min(trust, 65.0)

        dimensions = {
            "syntax": {"name": DIMENSION_LABELS["syntax"], **{k: v for k, v in d1.items()}},
            "semantic": {"name": DIMENSION_LABELS["semantic"], "score": d2["score"], "status": d2["status"],
                         "available": d2["available"], "details": d2["details"]},
            "dependency": {"name": DIMENSION_LABELS["dependency"], **{k: v for k, v in d3.items()}},
            "symbolic": {"name": DIMENSION_LABELS["symbolic"], **{k: v for k, v in d4.items()}},
            "fuzz": {"name": DIMENSION_LABELS["fuzz"], **{k: v for k, v in d5.items()}},
        }

        attempts_used = self._refinement_attempts(scan_id, vulnerability_index)
        attempts_remaining = max(0, MAX_REFINEMENT_ATTEMPTS - attempts_used)
        exhausted = attempts_remaining <= 0

        refinement_feedback = None
        if verdict != "Trustworthy":
            if new_vuln_introduced:
                new_vuln_line = next((ln for ln in d2["details"] if "NEW vulnerability type" in ln), "")
                refinement_feedback = (
                    "FFIPN REJECTED this patch: it appears to fix the original issue but introduces a "
                    f"DIFFERENT vulnerability. {new_vuln_line} Regenerate with explicit instruction to avoid "
                    "this new pattern, not just re-fix the original one."
                )
            elif fuzz_crashed:
                crash_line = d5["details"][0] if d5.get("details") else ""
                refinement_feedback = (
                    f"FFIPN flagged a REAL crash found during randomized fuzz testing: {crash_line} "
                    "Every other check passed, but this is empirical evidence of a runtime fault the patch "
                    "introduced or left unhandled (e.g. an unchecked NULL, an off-by-one, or an unhandled "
                    "edge-case input). Regenerate with explicit instruction to handle NULL/boundary/edge-case "
                    "inputs defensively, not just the original vulnerable pattern."
                )
            elif exhausted:
                refinement_feedback = (
                    f"Maximum refinement attempts ({MAX_REFINEMENT_ATTEMPTS}) reached for this vulnerability - "
                    "further automatic regeneration is disabled. Recommend manual review, a different LLM "
                    "prompt/strategy, or accepting a lower-confidence candidate instead."
                )
            else:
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
            "refinement_attempts_used": attempts_used,
            "refinement_attempts_remaining": attempts_remaining,
            "refinement_exhausted": exhausted and verdict != "Trustworthy",
            "new_vulnerability_introduced": new_vuln_introduced,
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
        }

        self.RESULTS.setdefault(scan_id, {}).setdefault(vulnerability_index, {})[patch_id] = result
        self._log_for_training(result)
        return result

    def _log_for_training(self, result: Dict):
        """Appends an UNLABELED row to data/ffipn_training_log.jsonl -
        see train_ffipn.py's docstring for how to turn these into real
        training data over time (and label_training_log.py for a
        no-frills CLI to actually assign the labels)."""
        try:
            _LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
            row = {
                "scan_id": result["scan_id"], "vulnerability_index": result["vulnerability_index"],
                "patch_id": result["patch_id"], "feature_vector": result["feature_vector"],
                "trust_score": result["trust_score"], "verdict": result["verdict"],
                "label": None,  # fill in 1/0 by hand (label_training_log.py) or from Juliet/Devign ground truth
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

    def label_patch(self, scan_id: str, vulnerability_index: int, patch_id: str, label: float) -> Dict:
        """
        Sets/updates the ground-truth label on this patch's MOST RECENT
        logged training row (data/ffipn_training_log.jsonl), so a human
        (via the in-app thumbs up/down widget, or label_training_log.py)
        can mark a real validation run as an actual good/bad patch
        without hand-editing the JSONL. Requires the patch to have been
        validated at least once already (i.e. a row already exists to
        label - see _log_for_training).
        """
        if label not in (0.0, 1.0):
            raise ValueError("label must be 0 or 1")
        if not _LOG_PATH.exists():
            raise KeyError("No training log yet for this patch - run FFIPN validation on it first.")

        rows = []
        with open(_LOG_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except Exception:
                    continue

        matched_idx = None
        for i in range(len(rows) - 1, -1, -1):  # search from the end - "most recent" wins
            r = rows[i]
            if (r.get("scan_id") == scan_id and r.get("vulnerability_index") == vulnerability_index
                    and r.get("patch_id") == patch_id):
                matched_idx = i
                break

        if matched_idx is None:
            raise KeyError("No logged validation run found for this patch - run FFIPN validation on it first.")

        rows[matched_idx]["label"] = label
        with open(_LOG_PATH, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")

        return {
            "scan_id": scan_id, "vulnerability_index": vulnerability_index,
            "patch_id": patch_id, "label": label,
        }


module5_service = Module5Service()

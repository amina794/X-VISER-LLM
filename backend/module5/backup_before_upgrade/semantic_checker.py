"""
Module 5: Hybrid Patch Validation - Dimension 2
Graph-Based Semantic Analysis
------------------------------------------------------------------
Genuinely reuses Module 2's GraphGPS detector (module2/detector.py's
`detector` singleton) rather than re-implementing vulnerability
detection here. The check is simple and honest: re-run Module 2's
detector on the PATCHED function text and see whether it still flags
the same vulnerability type at/near the same line.

Why this is the right "semantic" check for this project's current
state: Module 2's GraphGPS neural network is not yet wired into
`analyze_code()` for real inference (see /areas/x-viser-fyp.md - the
Colab training pipeline is still running); `analyze_code()` currently
runs a heuristic+contextual pass. This module deliberately calls
`analyze_code()` as a black box, NOT the raw GraphGPS embeddings -
that means: (a) it works correctly today, and (b) the moment the
trained GraphGPS weights are loaded (graphgps_model.pth exists),
`detector.analyze_code()` gets stronger automatically and so does this
check, with zero changes needed here.

If you later want to compare embedding SIMILARITY (not just re-
detection) once training finishes, GraphGPSDetector would need a
`.embed(code)` method exposing the pooled graph embedding before the
classification head - not added yet since the model isn't trained.
See the TODO at the bottom of this file.
"""
import sys
from pathlib import Path
from typing import Dict, List, Optional

_BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))


def check_semantic_fix(patched_function_text: str, vuln: Dict) -> Dict:
    """
    Re-runs Module 2's detector on the patched function in isolation.
    Returns:
      {
        "available": bool,
        "still_vulnerable": bool | None,   # None if unavailable
        "original_confidence": float,      # 0-1, from the ORIGINAL finding (vuln dict)
        "patched_confidence": float,       # 0-1, highest confidence Module 2 gives the
                                            # SAME vulnerability_type in the patched text (0 if none found)
        "confidence_drop": float,          # original - patched, clipped to [0, 1]
        "matches": list of Module 2 findings still present in the patched code
      }
    """
    original_confidence = float(vuln.get("confidence_score", vuln.get("confidence", 0.8)) or 0.8)
    vuln_type = vuln.get("vulnerability_type", "")

    try:
        from module2.detector import detector
    except Exception as e:
        return {
            "available": False, "still_vulnerable": None,
            "original_confidence": original_confidence, "patched_confidence": None,
            "confidence_drop": None, "matches": [],
            "error": f"Module 2 detector unavailable: {e}",
        }

    try:
        findings = detector.analyze_code(patched_function_text)
    except Exception as e:
        return {
            "available": False, "still_vulnerable": None,
            "original_confidence": original_confidence, "patched_confidence": None,
            "confidence_drop": None, "matches": [],
            "error": f"analyze_code() failed: {e}",
        }

    # Same vulnerability TYPE still present anywhere in the patched
    # function = the fix didn't remove the pattern Module 2 cares about.
    # A different, brand-new type appearing is a separate concern (the
    # dependency/context checker and confidence.py's regex checks cover
    # "newly introduced dangerous calls" already) - this dimension is
    # specifically "was THIS vulnerability actually fixed".
    same_type_matches = [f for f in findings if f.get("vulnerability_type") == vuln_type]
    patched_confidence = max((f["confidence_score"] for f in same_type_matches), default=0.0)

    return {
        "available": True,
        "still_vulnerable": len(same_type_matches) > 0,
        "original_confidence": original_confidence,
        "patched_confidence": patched_confidence,
        "confidence_drop": max(0.0, min(1.0, original_confidence - patched_confidence)),
        "matches": same_type_matches,
    }

# TODO (once module2/data/models/graphgps_model.pth is a genuinely
# trained checkpoint from the Colab pipeline): add
# `GraphGPSDetector.embed(code) -> np.ndarray` returning the pooled
# graph embedding before the classification head, then here compute
# cosine_similarity(embed(original_function), embed(patched_function))
# as an ADDITIONAL signal alongside still_vulnerable - high similarity
# + not-vulnerable = the fix is surgical (didn't rewrite unrelated
# logic); low similarity + not-vulnerable = the fix works but may have
# changed more of the function's behavior than necessary, worth a
# human glance.

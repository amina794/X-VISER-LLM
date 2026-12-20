"""
Module 6: Explainable Reporting - Aggregation Service
------------------------------------------------------------------
Pulls together, for one scan:
  - Module 2's detection findings + attention heatmap
  - Module 3's KLEE exploit-validation evidence (matched by line number -
    that's how module3/routes.py's VALIDATION_RESULTS is keyed)
  - Module 4's generated patch candidates, and whichever one is accepted
  - Module 5's FFIPN trust score for that accepted patch (if validated)

Nothing here re-computes anything - it only reads what the other modules
already stored in memory, so calling this is always fast (no LLM/KLEE/
compiler calls happen here). A finding with a missing step (e.g. never
validated, no patch generated yet) just gets None for that field - the
report renderer is expected to show a clear "not yet done" placeholder
rather than treat it as an error.
"""
import sys
from pathlib import Path
from typing import Dict, List, Optional

_BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))


def _get_validation_for_line(validation_results: List[Dict], line: Optional[int]) -> Optional[Dict]:
    if line is None:
        return None
    return next((r for r in validation_results if r.get("file_line") == line), None)


def _get_heatmap_entry(heatmap: List[Dict], line: Optional[int]) -> Optional[Dict]:
    if line is None:
        return None
    return next((h for h in heatmap if h.get("line") == line), None)


def build_scan_report(scan_id: str) -> Dict:
    from module2.routes import SCANS
    from module3.routes import VALIDATION_RESULTS
    from module4.service import module4_service
    from module5.service import module5_service

    if scan_id not in SCANS:
        raise KeyError(f"Scan '{scan_id}' not found")

    scan = SCANS[scan_id]
    vulns = scan.get("vulnerabilities", [])
    heatmap = scan.get("heatmap", [])
    validation_results = VALIDATION_RESULTS.get(scan_id, [])
    patches_by_vuln = module4_service.PATCHES.get(scan_id, {})
    ffipn_by_vuln = module5_service.get_all_for_scan(scan_id)  # {vuln_index: {patch_id: result}}

    findings = []
    for i, v in enumerate(vulns):
        line = v.get("line")
        validation = _get_validation_for_line(validation_results, line)
        heat_entry = _get_heatmap_entry(heatmap, line)
        candidates = patches_by_vuln.get(i, [])
        accepted_patch = next((c for c in candidates if c.get("status") == "accepted"), None)

        ffipn_result = None
        if accepted_patch:
            ffipn_result = ffipn_by_vuln.get(i, {}).get(accepted_patch.get("patch_id"))

        findings.append({
            "vulnerability_index": i,
            "vulnerability": v,
            "heatmap_entry": heat_entry,
            "validation": validation,
            "candidates_generated": len(candidates),
            "accepted_patch": accepted_patch,
            "ffipn_result": ffipn_result,
        })

    validated_count = sum(1 for f in findings if f["validation"])
    exploitable_count = sum(
        1 for f in findings if f["validation"] and f["validation"].get("exploitability_status") == "Exploitable"
    )
    accepted_count = sum(1 for f in findings if f["accepted_patch"])
    trust_scores = [f["ffipn_result"]["trust_score"] for f in findings if f["ffipn_result"]]
    trustworthy_count = sum(
        1 for f in findings if f["ffipn_result"] and f["ffipn_result"].get("verdict") == "Trustworthy"
    )

    summary = {
        "scan_id": scan_id,
        "file_name": scan.get("file_name"),
        "scan_mode": scan.get("scan_mode"),
        "timestamp": scan.get("timestamp"),
        "processing_time": scan.get("processing_time"),
        "total_vulnerabilities": len(vulns),
        "severity_breakdown": scan.get("severity_breakdown", {}),
        "validated_count": validated_count,
        "exploitable_count": exploitable_count,
        "accepted_patch_count": accepted_count,
        "trustworthy_patch_count": trustworthy_count,
        "average_trust_score": round(sum(trust_scores) / len(trust_scores), 1) if trust_scores else None,
    }

    return {"summary": summary, "findings": findings}

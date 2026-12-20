"""
Module 3: Exploit Validation (Symbolic Execution via KLEE + Docker)
"""
from fastapi import APIRouter, HTTPException, Depends
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from .service import module3_service
from auth.routes import get_current_user
from config import UPLOAD_DIR

router = APIRouter(prefix="/api/module3", tags=["Module 3: Exploit Validation"])

from persist import PersistentDict
VALIDATION_RESULTS = PersistentDict("validation_results")   # scan_id -> list[result dict]


def _get_scan_and_source(scan_id: str):
    """Pulls scan metadata from Module 2's in-memory store and re-reads
    the original uploaded source file from disk (saved by Module 2)."""
    from module2.routes import SCANS

    if scan_id not in SCANS:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")

    scan = SCANS[scan_id]
    file_path = UPLOAD_DIR / f"{scan_id}_{scan['file_name']}"

    if not file_path.exists():
        raise HTTPException(
            status_code=404,
            detail="Original source file no longer available on disk for this scan"
        )

    source_code = file_path.read_text(encoding="utf-8", errors="ignore")
    return scan, source_code


@router.post("/validate/{scan_id}/{vulnerability_index}")
async def validate_one(
    scan_id: str,
    vulnerability_index: int,
    current_user: dict = Depends(get_current_user)
):
    """
    Runs KLEE-based exploit validation on a single vulnerability from a
    previous Module 2 scan.
    """
    scan, source_code = _get_scan_and_source(scan_id)
    vulns = scan.get("vulnerabilities", [])

    if vulnerability_index < 0 or vulnerability_index >= len(vulns):
        raise HTTPException(status_code=400, detail="Invalid vulnerability_index")

    vuln = vulns[vulnerability_index]
    result = module3_service.validate_vulnerability(
        source_code, vuln, scan_id, file_name=scan.get("file_name", "")
    )

    VALIDATION_RESULTS.setdefault(scan_id, [])
    VALIDATION_RESULTS[scan_id] = [
        r for r in VALIDATION_RESULTS[scan_id] if r["file_line"] != vuln.get("line")
    ]
    VALIDATION_RESULTS[scan_id].append(result)

    return result


@router.post("/validate-all/{scan_id}")
async def validate_all(scan_id: str, limit: int = 5, current_user: dict = Depends(get_current_user)):
    """
    Runs exploit validation on the top `limit` vulnerabilities of a scan.
    """
    scan, source_code = _get_scan_and_source(scan_id)
    vulns = scan.get("vulnerabilities", [])[:limit]

    results = []
    for vuln in vulns:
        result = module3_service.validate_vulnerability(
            source_code, vuln, scan_id, file_name=scan.get("file_name", "")
        )
        results.append(result)

    VALIDATION_RESULTS[scan_id] = results
    return {"scan_id": scan_id, "total_validated": len(results), "results": results}


@router.get("/results/{scan_id}")
async def get_results(scan_id: str, current_user: dict = Depends(get_current_user)):
    """Returns previously computed validation results for a scan."""
    if scan_id not in VALIDATION_RESULTS:
        raise HTTPException(status_code=404, detail="No validation results for this scan yet")
    return {"scan_id": scan_id, "results": VALIDATION_RESULTS[scan_id]}

"""
Module 4: LLM-Enhanced Patch Generation - Routes
Builds on Module 2's stored scan/vulnerability data (same pattern
Module 3 uses) and, if available, Module 3's exploit-validation
evidence for the same line - matching SRS's pipeline order:
detect -> validate -> patch.
"""
import sys
from pathlib import Path

from fastapi import APIRouter, HTTPException, Depends

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from .service import module4_service
from .llm_client import LLMUnavailableError, LLMGenerationError
from .models import RegenerateRequest
from auth.routes import get_current_user
from config import UPLOAD_DIR

router = APIRouter(prefix="/api/module4", tags=["Module 4: LLM Patch Generation"])


def _get_scan_vuln_and_source(scan_id: str, vulnerability_index: int):
    """Same lookup pattern as Module 3: pulls scan + vulnerability from
    Module 2's in-memory store and re-reads the saved source file."""
    from module2.routes import SCANS

    if scan_id not in SCANS:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")

    scan = SCANS[scan_id]
    vulns = scan.get("vulnerabilities", [])
    if vulnerability_index < 0 or vulnerability_index >= len(vulns):
        raise HTTPException(status_code=400, detail="Invalid vulnerability_index")

    file_path = UPLOAD_DIR / f"{scan_id}_{scan['file_name']}"
    if not file_path.exists():
        raise HTTPException(
            status_code=404,
            detail="Original source file no longer available on disk for this scan"
        )

    source_code = file_path.read_text(encoding="utf-8", errors="ignore")
    return scan, vulns[vulnerability_index], source_code, str(file_path)


def _get_all_exploit_evidence(scan_id: str) -> list:
    """Best-effort: pulls ALL of Module 3's validation results for this
    scan (every line it has ever validated), or [] if Module 3 hasn't
    run yet. Used both for the primary vulnerability being patched and
    for cross-checking OTHER known vulnerabilities in the same function
    (see service.py's other_vulns_in_function handling)."""
    try:
        from module3.routes import VALIDATION_RESULTS
        return VALIDATION_RESULTS.get(scan_id, [])
    except Exception:
        return []


def _get_exploit_evidence(scan_id: str, file_line: int):
    """Best-effort: pulls Module 3's validation result for this specific
    line. Returns None (not an error) if Module 3 hasn't validated this
    line yet."""
    for result in _get_all_exploit_evidence(scan_id):
        if result.get("file_line") == file_line:
            return result
    return None


@router.post("/generate/{scan_id}/{vulnerability_index}")
async def generate_patches(
    scan_id: str,
    vulnerability_index: int,
    deep_verification: bool = False,
    current_user: dict = Depends(get_current_user)
):
    """FR-M8.1: generates 2-3 candidate patches for one vulnerability.
    `deep_verification` (opt-in, off by default): also re-runs KLEE on
    each patched candidate - much stronger evidence, but adds ~20s per
    candidate and requires Docker + Module 3 having already validated
    this vulnerability."""
    scan, vuln, source_code, file_path = _get_scan_vuln_and_source(scan_id, vulnerability_index)
    exploit_evidence = _get_exploit_evidence(scan_id, vuln.get("line"))
    all_vulns_in_scan = scan.get("vulnerabilities", [])
    all_exploit_evidence = _get_all_exploit_evidence(scan_id)
    print(f"[Module4/routes] generate: scan has {len(all_vulns_in_scan)} vulnerabilities total "
          f"(lines: {[v.get('line') for v in all_vulns_in_scan]}), "
          f"Module3 evidence available for {len(all_exploit_evidence)} lines "
          f"({[e.get('file_line') for e in all_exploit_evidence]})")

    try:
        return module4_service.generate_patches(
            scan_id, vulnerability_index, vuln, source_code, file_path,
            exploit_evidence, deep_verification, all_vulns_in_scan, all_exploit_evidence
        )
    except LLMUnavailableError as e:
        raise HTTPException(status_code=503, detail=str(e))
    except LLMGenerationError as e:
        raise HTTPException(status_code=502, detail=str(e))


@router.post("/regenerate/{scan_id}/{vulnerability_index}")
async def regenerate_patches(
    scan_id: str,
    vulnerability_index: int,
    body: RegenerateRequest = RegenerateRequest(),
    current_user: dict = Depends(get_current_user)
):
    """FR-M8.7 / FE-5: requests an additional, different candidate patch."""
    scan, vuln, source_code, file_path = _get_scan_vuln_and_source(scan_id, vulnerability_index)
    exploit_evidence = _get_exploit_evidence(scan_id, vuln.get("line"))
    all_vulns_in_scan = scan.get("vulnerabilities", [])
    all_exploit_evidence = _get_all_exploit_evidence(scan_id)
    print(f"[Module4/routes] regenerate: scan has {len(all_vulns_in_scan)} vulnerabilities total "
          f"(lines: {[v.get('line') for v in all_vulns_in_scan]}), "
          f"Module3 evidence available for {len(all_exploit_evidence)} lines "
          f"({[e.get('file_line') for e in all_exploit_evidence]})")

    try:
        return module4_service.regenerate_patches(
            scan_id, vulnerability_index, vuln, source_code, file_path,
            body.feedback, exploit_evidence, body.deep_verification,
            all_vulns_in_scan, all_exploit_evidence
        )
    except LLMUnavailableError as e:
        raise HTTPException(status_code=503, detail=str(e))
    except LLMGenerationError as e:
        raise HTTPException(status_code=502, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/patches/{scan_id}/{vulnerability_index}/{patch_id}/accept")
async def accept_patch(
    scan_id: str, vulnerability_index: int, patch_id: str,
    current_user: dict = Depends(get_current_user)
):
    """FR-M8.6: accepted patches move to the validation stage (Module 5, not yet built)."""
    try:
        return module4_service.set_patch_status(scan_id, vulnerability_index, patch_id, "accepted")
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/patches/{scan_id}/{vulnerability_index}/{patch_id}/reject")
async def reject_patch(
    scan_id: str, vulnerability_index: int, patch_id: str,
    current_user: dict = Depends(get_current_user)
):
    """FR-M8.6: reject an individual candidate patch."""
    try:
        return module4_service.set_patch_status(scan_id, vulnerability_index, patch_id, "rejected")
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/patches/{scan_id}")
async def list_patches(scan_id: str, current_user: dict = Depends(get_current_user)):
    """Returns all previously generated patches for every vulnerability in a scan."""
    patches = module4_service.get_patches(scan_id)
    if not patches:
        raise HTTPException(status_code=404, detail="No patches generated yet for this scan")
    return {"scan_id": scan_id, "patches": patches}


@router.get("/health")
async def module4_health():
    from .llm_client import OllamaClient
    client = OllamaClient()
    available = client.is_available()
    return {
        "status": "online" if available else "degraded",
        "ollama_reachable_and_model_ready": available,
        "model": client.model,
        "note": None if available else f"Run 'ollama pull {client.model}' and ensure Ollama is running",
    }

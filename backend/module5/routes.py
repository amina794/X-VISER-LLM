"""
Module 5: Hybrid Patch Validation - Routes
Same lookup pattern as Module 3/4: pulls scan + vulnerability from
Module 2's in-memory store, re-reads the saved source file, and
requires the patch to already exist (Module 4 must have generated it
first).

NOTE ON CONCURRENCY: validate_patch() below used to call
module5_service.validate_patch(...) directly inside an `async def`
route. That call is genuinely SYNCHRONOUS and blocking (compile
subprocess, KLEE Docker call, fuzz-harness compile+run) - running it
directly inside an async handler blocks FastAPI's single event loop
for the whole duration (can be 10-20+ seconds with fuzzing on),
freezing every OTHER concurrent request the server is handling, not
just this one. run_in_threadpool moves that blocking work onto a
worker thread so the event loop stays free.
"""
import sys
from pathlib import Path

from fastapi import APIRouter, HTTPException, Depends
from fastapi.concurrency import run_in_threadpool

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from .service import module5_service
from .models import ValidateRequest, LabelRequest
from auth.routes import get_current_user
from config import UPLOAD_DIR

router = APIRouter(prefix="/api/module5", tags=["Module 5: Hybrid Patch Validation (FFIPN)"])


def _get_scan_vuln_and_source(scan_id: str, vulnerability_index: int):
    from module2.routes import SCANS

    if scan_id not in SCANS:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")

    scan = SCANS[scan_id]
    vulns = scan.get("vulnerabilities", [])
    if vulnerability_index < 0 or vulnerability_index >= len(vulns):
        raise HTTPException(status_code=400, detail="Invalid vulnerability_index")

    file_path = UPLOAD_DIR / f"{scan_id}_{scan['file_name']}"
    if not file_path.exists():
        raise HTTPException(status_code=404, detail="Original source file no longer available on disk for this scan")

    source_code = file_path.read_text(encoding="utf-8", errors="ignore")
    return scan, vulns[vulnerability_index], source_code, str(file_path)


@router.post("/validate/{scan_id}/{vulnerability_index}/{patch_id}")
async def validate_patch(
    scan_id: str,
    vulnerability_index: int,
    patch_id: str,
    body: ValidateRequest = ValidateRequest(),
    current_user: dict = Depends(get_current_user),
):
    """
    Runs all 5 FFIPN dimensions on one accepted candidate patch and
    returns the learned trust score + full breakdown. Safe to call
    multiple times (e.g. re-run after switching to a different
    candidate) - each call overwrites the stored result for this
    patch_id. Runs off the event loop (see module docstring) since
    this does real subprocess/Docker work that can take several
    seconds.
    """
    _, vuln, source_code, file_path = _get_scan_vuln_and_source(scan_id, vulnerability_index)
    is_cpp = file_path.lower().endswith((".cpp", ".cc", ".cxx", ".hpp"))

    try:
        return await run_in_threadpool(
            module5_service.validate_patch,
            scan_id, vulnerability_index, patch_id, vuln, source_code,
            is_cpp=is_cpp, run_fuzz=body.run_fuzz, fuzz_iterations=body.fuzz_iterations,
        )
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/result/{scan_id}/{vulnerability_index}/{patch_id}")
async def get_result(scan_id: str, vulnerability_index: int, patch_id: str,
                      current_user: dict = Depends(get_current_user)):
    result = module5_service.get_result(scan_id, vulnerability_index, patch_id)
    if not result:
        raise HTTPException(status_code=404, detail="No FFIPN validation result yet for this patch - call /validate first.")
    return result


@router.get("/results/{scan_id}")
async def get_all_results(scan_id: str, current_user: dict = Depends(get_current_user)):
    return {"scan_id": scan_id, "results": module5_service.get_all_for_scan(scan_id)}


@router.post("/label/{scan_id}/{vulnerability_index}/{patch_id}")
async def label_patch(
    scan_id: str,
    vulnerability_index: int,
    patch_id: str,
    body: LabelRequest,
    current_user: dict = Depends(get_current_user),
):
    """
    Powers the in-app thumbs up/down widget on the Patch Validation
    FFIPN dashboard - lets a human mark a real validated patch as
    actually good (1) or actually bad (0), writing straight into
    data/ffipn_training_log.jsonl so it's ready for the next
    `python -m module5.train_ffipn` run. Requires the patch to already
    have a validation result (POST /validate must run first).
    """
    try:
        return module5_service.label_patch(scan_id, vulnerability_index, patch_id, body.label)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/reload-model")
async def reload_model(current_user: dict = Depends(get_current_user)):
    """
    Hot-reloads FFIPN's trained weights from disk without restarting
    the FastAPI server - call this right after `python -m
    module5.train_ffipn` finishes so newly-trained weights take effect
    immediately during a dev/demo session.
    """
    from .ffipn_model import ffipn_scorer
    ffipn_scorer.reload()
    return {"status": "reloaded", "trained": ffipn_scorer.trained}


@router.get("/health")
async def module5_health():
    from .ffipn_model import ffipn_scorer
    return {
        "status": "online",
        "ffipn_trained": ffipn_scorer.trained,
        "note": None if ffipn_scorer.trained else
                "FFIPN is using fallback weights - run 'python -m module5.train_ffipn' in backend/ to train it, "
                "then POST /api/module5/reload-model (or restart the server) to pick it up.",
    }

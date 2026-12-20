"""
Module 2: Vulnerability Detection with Graph Transformer + CodeBERT
"""
from fastapi import APIRouter, HTTPException, UploadFile, File, Form, Depends
from starlette.concurrency import run_in_threadpool
from datetime import datetime
import os, uuid, sys, json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from .detector import GraphGPSDetector
from auth.routes import get_current_user
from config import UPLOAD_DIR, ALLOWED_EXTENSIONS
from scan_progress import tracker, ScanCancelled

router = APIRouter(prefix="/api/module2", tags=["Module 2: Vulnerability Detection"])

detector = GraphGPSDetector()
from persist import PersistentDict
SCANS = PersistentDict("scans_module2")


def _owner(user):
    return user.get("email") or user.get("fullName") or "user"


def _label(v):
    t = v.get("type") or v.get("vulnerability_type") or v.get("vuln_type") or "finding"
    ln = v.get("line") or v.get("line_number")
    return "%s (line %s)" % (t, ln) if ln else str(t)


def _run_pipeline(code, file_name, scan_mode, scan_id, job_id):
    """Blocking scan pipeline. Runs in a worker thread so progress can be polled."""
    import time

    def log(msg, level="INFO"):
        if job_id:
            tracker.log(job_id, msg, level)

    def cp():
        if job_id:
            tracker.checkpoint(job_id)

    def begin(k, d=""):
        if job_id:
            tracker.begin(job_id, k, d)

    def upd(k, f, d=None):
        if job_id:
            tracker.update(job_id, k, f, d)

    def fin(k, d="", status="done"):
        if job_id:
            tracker.finish(job_id, k, d, status)

    start = time.time()

    cp()
    begin("detect", "Running the rule-based detector and model scoring")
    log("Starting vulnerability detection")
    vulns = detector.analyze_code(code)
    fin("detect", "%d potential vulnerabilities found" % len(vulns))
    log("Detection finished: %d potential vulnerabilities" % len(vulns))

    cp()
    begin("highlight", "Building risk highlights")
    heatmap = detector.generate_heatmap(code)
    fin("highlight", "%d highlighted regions" % min(len(heatmap), 50))
    log("Risk highlights generated")

    processing_time = round(time.time() - start, 2)

    result = {
        "scan_id": scan_id,
        "file_name": file_name,
        "scan_mode": scan_mode,
        "status": "completed",
        "processing_time": processing_time,
        "timestamp": datetime.now().isoformat(),
        "total_vulnerabilities": len(vulns),
        "vulnerabilities": vulns[:50],
        "heatmap": heatmap[:50],
        "severity_breakdown": {
            "critical": len([v for v in vulns if v['risk_level'] == 'CRITICAL']),
            "high": len([v for v in vulns if v['risk_level'] == 'HIGH']),
            "medium": len([v for v in vulns if v['risk_level'] == 'MEDIUM']),
            "low": len([v for v in vulns if v['risk_level'] == 'LOW']),
        },
        "detection_engine": "GraphCodeBERT + Pattern Matching v2.0"
    }

    # FR-M4.3: Standard/Deep scan modes automatically run
    # Module 3 (Exploit Validation) right after detection.
    stopped = False
    if scan_mode in ("standard", "deep"):
        if vulns:
            n = min(5, len(vulns))
            begin("validate", "Starting KLEE validation")
            try:
                from module3.service import module3_service
                validation_results = []
                try:
                    for i, v in enumerate(vulns[:5]):  # capped - KLEE runs take real time
                        cp()
                        upd("validate", float(i) / n, "Validating finding %d of %d with KLEE" % (i + 1, n))
                        log("KLEE validation %d/%d: %s" % (i + 1, n, _label(v)))
                        vr = module3_service.validate_vulnerability(
                            code, v, scan_id, file_name=file_name
                        )
                        validation_results.append(vr)
                        log("KLEE validation %d/%d finished" % (i + 1, n))
                except ScanCancelled:
                    stopped = True
                    result["partial"] = True
                    log("Stopped by the user - saving the partial results", "WARN")
                result["validation_results"] = validation_results
                fin("validate", "%d of %d findings validated" % (len(validation_results), n))
            except Exception as ve:
                result["validation_results"] = []
                result["validation_error"] = str(ve)
                log("Exploit validation failed: %s" % ve, "ERROR")
                fin("validate", "Validation failed", "failed")
        else:
            fin("validate", "No findings to validate", "skipped")
            log("No findings to validate")

    if scan_mode == "deep":
        result["patch_generation_status"] = "not_run"
        if stopped:
            fin("patch", "Not run (scan stopped)", "skipped")
        elif not vulns:
            fin("patch", "No findings to patch", "skipped")
            result["patch_generation_status"] = "no_findings"
        else:
            m = min(3, len(vulns))
            begin("patch", "Starting patch generation with the local LLM")
            done_patches = 0
            try:
                from module4.service import module4_service
                from module4.llm_client import LLMUnavailableError, LLMGenerationError
                file_path = str(UPLOAD_DIR / f"{scan_id}_{file_name}")
                evidence_all = result.get("validation_results") or []
                try:
                    for i, v in enumerate(vulns[:m]):  # capped - each finding needs several LLM calls
                        cp()
                        upd("patch", float(i) / m, "Generating patches for finding %d of %d" % (i + 1, m))
                        log("Patch generation %d/%d: %s" % (i + 1, m, _label(v)))
                        ev = next((e for e in evidence_all if e.get("file_line") == v.get("line")), None)
                        try:
                            module4_service.generate_patches(
                                scan_id, i, v, code, file_path, ev, False, vulns, evidence_all
                            )
                            done_patches += 1
                            log("Patch generation %d/%d finished" % (i + 1, m))
                        except (LLMUnavailableError, LLMGenerationError) as le:
                            log("Patch generation %d/%d failed: %s" % (i + 1, m, le), "ERROR")
                            if isinstance(le, LLMUnavailableError):
                                raise
                except ScanCancelled:
                    stopped = True
                    result["partial"] = True
                    log("Stopped by the user - saving the partial results", "WARN")
                result["patch_generation_status"] = "completed" if done_patches == m else ("partial" if done_patches else "failed")
                result["patches_generated_for"] = done_patches
                fin("patch", "%d of %d findings patched" % (done_patches, m), "done" if done_patches else "failed")
            except Exception as pe:
                result["patch_generation_status"] = "partial" if done_patches else "failed"
                result["patches_generated_for"] = done_patches
                result["patch_error"] = str(pe)
                log("Patch generation stopped: %s" % pe, "ERROR")
                fin("patch", "%d findings patched; the LLM was not available" % done_patches if done_patches else "LLM not available", "done" if done_patches else "failed")

    if not stopped:
        cp()
    begin("save", "Saving the scan")
    SCANS[scan_id] = result
    history_file = Path(__file__).resolve().parent.parent / "data" / "scans.json"
    try:
        if history_file.exists():
            with open(history_file, 'r') as f:
                history = json.load(f)
        else:
            history = []
        history.insert(0, result)
        with open(history_file, 'w') as f:
            json.dump(history[:50], f, indent=2)
    except Exception:
        pass
    fin("save", "Scan saved as %s" % scan_id)
    log("Results saved as %s" % scan_id)
    return result


@router.post("/detect")
async def detect_vulnerabilities(
    file: UploadFile = File(...),
    scan_mode: str = Form(default="fast"),
    job_id: str = Form(default=""),
    current_user: dict = Depends(get_current_user)
):
    """
    Detect vulnerabilities using Graph Transformer + CodeBERT
    """
    job_id = (job_id or "").strip()[:64]
    if job_id:
        tracker.start(job_id, _owner(current_user), file.filename if file else "", scan_mode)

    if not file or not file.filename:
        if job_id:
            tracker.fail(job_id, "No file")
        raise HTTPException(status_code=400, detail="No file")

    ext = Path(file.filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        if job_id:
            tracker.fail(job_id, "Invalid type: %s" % ext)
        raise HTTPException(status_code=400, detail=f"Invalid type: {ext}")

    scan_id = f"SCAN-{datetime.now().strftime('%Y%m%d')}-{str(uuid.uuid4())[:6].upper()}"
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    file_path = UPLOAD_DIR / f"{scan_id}_{file.filename}"

    try:
        if job_id:
            tracker.begin(job_id, "upload", "Receiving %s" % file.filename)
        content = await file.read()
        code = content.decode('utf-8', errors='ignore')
        with open(file_path, "wb") as f:
            f.write(content)
        if job_id:
            tracker.set_size(job_id, len(content))
            tracker.log(job_id, "File received: %s (%.1f KB)" % (file.filename, len(content) / 1024.0))
            tracker.finish(job_id, "upload", "%.1f KB read" % (len(content) / 1024.0))

        result = await run_in_threadpool(_run_pipeline, code, file.filename, scan_mode, scan_id, job_id)

        if job_id:
            tracker.complete(job_id, scan_id, bool(result.get("partial")))
        return result

    except ScanCancelled:
        if os.path.exists(file_path):
            os.remove(file_path)
        if job_id:
            tracker.cancelled(job_id)
        raise HTTPException(status_code=409, detail="Scan stopped by the user")
    except Exception as e:
        if os.path.exists(file_path):
            os.remove(file_path)
        if job_id:
            tracker.fail(job_id, str(e))
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/progress/{job_id}")
async def scan_progress(job_id: str, since: int = 0, current_user: dict = Depends(get_current_user)):
    """Live progress, stage status and new log lines of a running scan"""
    snap = tracker.snapshot(job_id, _owner(current_user), since)
    if snap is None:
        raise HTTPException(status_code=404, detail="Unknown scan job")
    return snap


@router.post("/progress/{job_id}/{action}")
async def scan_control(job_id: str, action: str, current_user: dict = Depends(get_current_user)):
    """Pause, resume or stop a running scan (pause: Deep mode only)"""
    if action not in ("pause", "resume", "cancel"):
        raise HTTPException(status_code=400, detail="Unknown action")
    ok, msg = tracker.control(job_id, _owner(current_user), action)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"ok": True, "message": msg}


@router.get("/scans")
async def list_scans(current_user: dict = Depends(get_current_user)):
    """Get all scans"""
    scans_list = list(SCANS.values())
    scans_list.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
    return {"scans": scans_list, "total": len(scans_list)}

@router.get("/scans/{scan_id}")
async def get_scan(scan_id: str, current_user: dict = Depends(get_current_user)):
    """Get specific scan"""
    if scan_id not in SCANS:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")
    return SCANS[scan_id]

@router.get("/stats")
async def get_stats(current_user: dict = Depends(get_current_user)):
    """Get vulnerability statistics"""
    all_vulns = []
    for scan in SCANS.values():
        all_vulns.extend(scan.get('vulnerabilities', []))

    return {
        "total_scans": len(SCANS),
        "total_vulnerabilities": len(all_vulns),
        "by_type": {},
        "by_risk": {
            "critical": len([v for v in all_vulns if v.get('risk_level') == 'CRITICAL']),
            "high": len([v for v in all_vulns if v.get('risk_level') == 'HIGH']),
            "medium": len([v for v in all_vulns if v.get('risk_level') == 'MEDIUM']),
            "low": len([v for v in all_vulns if v.get('risk_level') == 'LOW']),
        }
    }

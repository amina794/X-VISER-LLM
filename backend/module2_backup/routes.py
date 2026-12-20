"""
Module 2 API Routes
"""
from fastapi import APIRouter, HTTPException, UploadFile, File, Form, Depends, status
from datetime import datetime
import os
import uuid
import sys
from pathlib import Path

# FIX: Absolute import
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from .service import module2_service
from auth.routes import get_current_user
from config import UPLOAD_DIR, ALLOWED_EXTENSIONS

router = APIRouter(prefix="/api/module2", tags=["Module 2: Vulnerability Detection"])

from config import UPLOAD_DIR, ALLOWED_EXTENSIONS

router = APIRouter(prefix="/api/module2", tags=["Module 2: Vulnerability Detection"])

SCANS = {}

def validate_file(filename: str) -> bool:
    ext = Path(filename).suffix.lower()
    return ext in ALLOWED_EXTENSIONS

@router.post("/detect")
async def detect_vulnerabilities(
    file: UploadFile = File(..., description="C/C++ source file"),
    scan_mode: str = Form(default="fast"),
    current_user: dict = Depends(get_current_user)
):
    """
    Upload file and run vulnerability detection (Module 1 + Module 2)
    """
    
    if not file or not file.filename:
        raise HTTPException(status_code=400, detail="No file provided")
    
    if not validate_file(file.filename):
        raise HTTPException(status_code=400, detail=f"Invalid file type")
    
    scan_id = f"SCAN-{datetime.now().strftime('%Y')}-{str(uuid.uuid4())[:3].upper()}"
    
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    file_path = UPLOAD_DIR / f"{scan_id}_{file.filename}"
    
    try:
        content = await file.read()
        with open(file_path, "wb") as f:
            f.write(content)
        
        import time
        start_time = time.time()
        
        result = module2_service.detect_vulnerabilities(
            file_path=str(file_path),
            scan_mode=scan_mode
        )
        
        processing_time = round(time.time() - start_time, 2)
        
        if 'error' in result:
            raise HTTPException(status_code=500, detail=result['error'])
        
        scan_result = {
            "scan_id": scan_id,
            "file_name": file.filename,
            "scan_mode": scan_mode,
            "status": "completed",
            "processing_time": processing_time,
            "timestamp": datetime.now().isoformat(),
            "module1": result.get('module1', {}),
            "module2": result.get('module2', {}),
            "total_vulnerabilities": result['module2']['summary']['total_vulnerabilities']
        }
        
        SCANS[scan_id] = scan_result
        
        return scan_result
        
    except HTTPException:
        raise
    except Exception as e:
        if os.path.exists(file_path):
            os.remove(file_path)
        raise HTTPException(status_code=500, detail=f"Detection failed: {str(e)}")

@router.get("/scans")
async def list_scans(current_user: dict = Depends(get_current_user)):
    """Get all detection scans"""
    scans_list = list(SCANS.values())
    scans_list.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
    return {"scans": scans_list, "total": len(scans_list)}

@router.get("/scans/{scan_id}")
async def get_scan(scan_id: str, current_user: dict = Depends(get_current_user)):
    """Get specific scan"""
    if scan_id not in SCANS:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")
    return SCANS[scan_id]
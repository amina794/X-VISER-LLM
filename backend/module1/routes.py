"""
Module 1 API Routes
"""
from fastapi import APIRouter, HTTPException, UploadFile, File, Form, Depends, status
from typing import List, Optional
from datetime import datetime
import os
import uuid
import sys
from pathlib import Path

# FIXED: Absolute imports
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from .models import ScanResponse, ScanListResponse
from .service import module1_service
from auth.routes import get_current_user
from config import UPLOAD_DIR, ALLOWED_EXTENSIONS

router = APIRouter(prefix="/api/module1", tags=["Module 1: Code Representation"])

# In-memory scan storage
from persist import PersistentDict
SCANS = PersistentDict("scans_module1")

def validate_file(filename: str) -> bool:
    """Validate file extension"""
    ext = Path(filename).suffix.lower()
    return ext in ALLOWED_EXTENSIONS

@router.post("/upload-and-analyze", response_model=ScanResponse)
async def upload_and_analyze(
    file: UploadFile = File(..., description="C/C++ source file (.c, .cpp, .h, .hpp, .zip)"),
    scan_mode: str = Form(default="fast", description="Scan mode: fast, standard, deep"),
    current_user: dict = Depends(get_current_user)
):
    """
    Upload C/C++ file and run Module 1 analysis
    """
    
    if not file or not file.filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No file provided"
        )
    
    if not validate_file(file.filename):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid file type. Allowed: {', '.join(ALLOWED_EXTENSIONS)}"
        )
    
    if scan_mode not in ["fast", "standard", "deep"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid scan mode. Use: fast, standard, deep"
        )
    
    # Generate scan ID
    scan_id = f"SCAN-{datetime.now().strftime('%Y')}-{str(uuid.uuid4())[:3].upper()}"
    
    # Save uploaded file
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    file_path = UPLOAD_DIR / f"{scan_id}_{file.filename}"
    
    try:
        content = await file.read()
        
        with open(file_path, "wb") as f:
            f.write(content)
        
        file_size = os.path.getsize(file_path)
        if file_size > 100 * 1024 * 1024:
            os.remove(file_path)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="File size exceeds 100MB limit"
            )
        
        import time
        start_time = time.time()
        
        result = module1_service.analyze_file(
            file_path=str(file_path),
            scan_mode=scan_mode
        )
        
        processing_time = round(time.time() - start_time, 2)
        
        scan_result = {
            "scan_id": scan_id,
            "file_name": file.filename,
            "scan_mode": scan_mode,
            "status": "completed",
            "processing_time": processing_time,
            "timestamp": datetime.now().isoformat(),
            "stages": result.get("stages", {}),
            "summary": result.get("summary", {})
        }
        
        SCANS[scan_id] = scan_result
        
        return scan_result
        
    except HTTPException:
        raise
    except Exception as e:
        if os.path.exists(file_path):
            os.remove(file_path)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Analysis failed: {str(e)}"
        )

@router.get("/scans", response_model=ScanListResponse)
async def list_scans(current_user: dict = Depends(get_current_user)):
    """
    Get all scans (sorted by timestamp, newest first)
    """
    scans_list = list(SCANS.values())
    scans_list.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
    
    return ScanListResponse(
        scans=scans_list,
        total=len(scans_list)
    )

@router.get("/scans/{scan_id}", response_model=ScanResponse)
async def get_scan(
    scan_id: str,
    current_user: dict = Depends(get_current_user)
):
    """
    Get specific scan by ID
    """
    if scan_id not in SCANS:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found"
        )
    
    return SCANS[scan_id]

@router.get("/health")
async def module1_health():
    """
    Module 1 health check
    """
    return {
        "module": "Module 1: Code Representation",
        "status": "operational",
        "stages": ["AST Generation", "PDG Construction", "Feature Extraction", "Graph Optimization", "Context Preservation"],
        "supported_files": list(ALLOWED_EXTENSIONS),
        "scan_modes": ["fast", "standard", "deep"]
    }

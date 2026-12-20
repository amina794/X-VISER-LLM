"""
Module 1 Pydantic Models
"""
from pydantic import BaseModel, Field
from typing import Optional, Dict, List, Any
from datetime import datetime

class ScanRequest(BaseModel):
    """Scan request parameters"""
    scan_mode: str = Field(default="fast", description="Scan mode: fast, standard, deep")

class StageResult(BaseModel):
    """Stage execution result"""
    status: str = "pending"  # pending, running, success, error
    details: Optional[Dict[str, Any]] = None
    error: Optional[str] = None

class Module1Result(BaseModel):
    """Module 1 analysis result"""
    stages: Dict[str, StageResult] = {}
    summary: Dict[str, Any] = {}

class ScanResponse(BaseModel):
    """Complete scan response"""
    scan_id: str
    file_name: str
    scan_mode: str
    status: str
    processing_time: float
    timestamp: str
    stages: Optional[Dict[str, Any]] = None
    summary: Optional[Dict[str, Any]] = None
    error: Optional[str] = None

class ScanListResponse(BaseModel):
    """List of scans"""
    scans: List[ScanResponse]
    total: int
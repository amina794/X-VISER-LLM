"""
Module 6: Explainable Reporting - Routes
"""
import sys
from pathlib import Path

from fastapi import APIRouter, HTTPException, Depends

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from .service import build_scan_report
from auth.routes import get_current_user

router = APIRouter(prefix="/api/module6", tags=["Module 6: Explainable Reporting"])


@router.get("/report/{scan_id}")
async def get_scan_report(scan_id: str, current_user: dict = Depends(get_current_user)):
    """
    Returns the consolidated report for one scan: an executive summary
    plus, per vulnerability, whatever evidence Modules 2-5 have produced
    so far (detection, heatmap, KLEE validation, accepted patch, FFIPN
    score). Safe to call at any point in a scan's lifecycle - findings
    that haven't reached later stages just come back with those fields
    as null.
    """
    try:
        return build_scan_report(scan_id)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))

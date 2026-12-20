"""
Module 7: Evaluation & Benchmarking - Routes
"""
import sys
from pathlib import Path

from fastapi import APIRouter, Depends

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from .service import summary
from auth.routes import get_current_user

router = APIRouter(prefix="/api/module7", tags=["Module 7: Evaluation & Benchmarking"])


@router.get("/summary")
async def get_summary(current_user: dict = Depends(get_current_user)):
    """
    Evaluation results for SRS 1.7.7 (FE-1 .. FE-5), computed from the saved
    score files, FFIPN reports and KLEE results. Read-only.
    """
    return summary()

"""
Module 4: LLM-Enhanced Patch Generation - Data Models
Matches SRS Mockup M8 (LLM Patch Generation Interface).
"""
from pydantic import BaseModel
from typing import List, Optional, Dict


class DiffData(BaseModel):
    unified: str
    changes: List[Dict]
    lines_added: int
    lines_removed: int


class PatchCandidate(BaseModel):
    patch_id: str
    strategy: str                  # "minimal" | "defensive" | "template_guided" | "refined"
    strategy_label: str
    description: str               # FR-M8.5
    original_code: str
    patched_code: Optional[str]    # None if the LLM output couldn't be parsed
    diff: Optional[DiffData]       # None if patched_code is None
    confidence: int                # FR-M8.4, 0-100 (heuristic, see confidence.py)
    confidence_signals: List[str]
    compiles_cleanly: Optional[bool] = None  # None = no compiler available to check
    dynamic_verification: Optional[str] = None  # "Exploitable"/"Potential"/"Non-Exploitable"/None = not checked
    template_used: Optional[str] = None
    status: str = "pending"        # "pending" | "accepted" | "rejected", FR-M8.6
    generated_at: str


class GeneratePatchesResponse(BaseModel):
    scan_id: str
    vulnerability_index: int
    vulnerability_type: str
    file_line: int
    function_name: Optional[str]
    llm_model: str
    candidates: List[PatchCandidate]


class RegenerateRequest(BaseModel):
    feedback: Optional[str] = None   # FE-5: optional validation feedback to steer the retry
    deep_verification: bool = False  # opt-in: also re-run KLEE on the patched code (slower)


class PatchActionResponse(BaseModel):
    scan_id: str
    vulnerability_index: int
    patch_id: str
    status: str

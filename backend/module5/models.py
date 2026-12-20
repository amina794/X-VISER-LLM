"""
Module 5: Hybrid Patch Validation - Data Models
Matches the SRS shape: FFIPN evaluates a candidate patch along 5
dimensions, outputs a trustworthiness score, and (optionally) feeds
error signals back to Module 4 for LLM refinement.
"""
from pydantic import BaseModel
from typing import Dict, List, Optional


class DimensionResult(BaseModel):
    name: str                      # e.g. "Syntax & AST Correctness"
    score: float                   # 0.0 - 1.0 (None-safe: unavailable -> 0.5, neutral)
    status: str                    # short label e.g. "Compiled cleanly" / "Still vulnerable"
    available: bool                # False if this check couldn't run (compiler missing, etc.)
    details: List[str] = []        # human-readable evidence lines


class FFIPNResult(BaseModel):
    scan_id: str
    vulnerability_index: int
    patch_id: str
    trust_score: float             # 0-100, FFIPN's learned output
    verdict: str                   # "Trustworthy" | "Needs Review" | "Reject"
    dimensions: Dict[str, DimensionResult]
    feature_vector: List[float]    # raw 14-dim input the network saw (for the report/debugging)
    refinement_feedback: Optional[str] = None  # only set when verdict != Trustworthy
    # How many "Send back for refinement" rounds this vulnerability has
    # already gone through, and how many more are allowed before Module
    # 5 stops recommending further automatic regeneration (see
    # service.py's MAX_REFINEMENT_ATTEMPTS).
    refinement_attempts_used: int = 0
    refinement_attempts_remaining: int = 3
    refinement_exhausted: bool = False
    # True when Module 2's re-scan found a DIFFERENT vulnerability type
    # than the one this patch was meant to fix - forces verdict="Reject"
    # regardless of the learned trust_score (see service.py).
    new_vulnerability_introduced: bool = False
    evaluated_at: str


class ValidateRequest(BaseModel):
    run_fuzz: bool = True          # fuzzing is the slowest check (~2-5s); opt-out if needed
    fuzz_iterations: int = 200


class LabelRequest(BaseModel):
    label: float  # 1.0 = this was actually a good/safe patch, 0.0 = it wasn't

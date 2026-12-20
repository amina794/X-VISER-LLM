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
    feature_vector: List[float]    # raw 7-dim input the network saw (for the report/debugging)
    refinement_feedback: Optional[str] = None  # only set when verdict != Trustworthy
    evaluated_at: str


class ValidateRequest(BaseModel):
    run_fuzz: bool = True          # fuzzing is the slowest check (~2-5s); opt-out if needed
    fuzz_iterations: int = 200

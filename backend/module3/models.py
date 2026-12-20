"""
Module 3: Exploit Validation - Data Models
Matches SRS Mockup M7 (Exploit Validation Evidence)
"""
from pydantic import BaseModel
from typing import List, Optional


class SymbolicVariable(BaseModel):
    variable: str
    type: str
    constraints: str


class ConcreteInput(BaseModel):
    description: str
    length_bytes: int
    value: str          # printable / hex-escaped representation
    generated_by: str = "KLEE Symbolic Execution Engine"


class ValidationRequest(BaseModel):
    scan_id: str
    vulnerability_index: int   # index into the scan's vulnerabilities list


class ValidationResult(BaseModel):
    vulnerability_id: str
    file_line: int
    vulnerability_type: str
    exploitability_status: str          # "Exploitable" | "Potential" | "Non-Exploitable"
    confidence: float
    concrete_input: Optional[ConcreteInput] = None
    path_constraints: List[str] = []
    symbolic_variables: List[SymbolicVariable] = []
    dynamic_test_result: Optional[str] = None
    execution_path: List[dict] = []
    engine: str = "KLEE 3.2 Symbolic Execution"
    analysis_notes: str = ""

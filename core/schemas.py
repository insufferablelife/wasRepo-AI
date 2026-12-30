from typing import Literal, Optional
from pydantic import BaseModel, Field

Severity = Literal["Critical", "High", "Medium", "Low", "Informational"]
ScanStatus = Literal["resolved", "persistent", "new", "manual_only"]

class NormalizedFinding(BaseModel):
    finding_id: str
    source: Literal["zap", "threat_model", "manual_validation"]
    title: str
    endpoint_or_component: str = ""
    cwe_id: Optional[str] = None
    severity: Severity = "Medium"
    status: ScanStatus = "new"
    manual_validation_note: Optional[str] = None
    manual_exploitable: Optional[bool] = None
    stride_category: Optional[str] = None
    owasp_category: Optional[str] = None
    evidence: str = ""

class AssessmentBundle(BaseModel):
    architecture_summary: str = ""
    trust_boundaries: list[str] = Field(default_factory=list)
    implemented_mitigations: str = ""
    audience: Literal["security_engineer", "top_management"] = "security_engineer"
    findings: list[NormalizedFinding] = Field(default_factory=list)

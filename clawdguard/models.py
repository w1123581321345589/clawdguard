from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel

from .checks.base import Severity


class ScanSummary(BaseModel):
    total_checks: int
    critical: int
    high: int
    medium: int
    low: int
    passed: int
    skipped: int
    overall_status: str


class EvidenceOutput(BaseModel):
    file: Optional[str] = None
    line: Optional[int] = None
    value: Optional[str] = None
    details: Optional[str] = None


class Finding(BaseModel):
    id: str
    name: str
    severity: str
    status: str
    description: str
    evidence: Optional[EvidenceOutput] = None
    remediation: Optional[str] = None


class ScanReport(BaseModel):
    scanner_version: str
    scan_timestamp: str
    target_path: str
    clawdbot_version: Optional[str] = None
    summary: ScanSummary
    findings: List[Finding]

    def to_dict(self) -> dict:
        return self.model_dump(exclude_none=True)

from pydantic import BaseModel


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
    file: str | None = None
    line: int | None = None
    value: str | None = None
    details: str | None = None


class Finding(BaseModel):
    id: str
    name: str
    severity: str
    status: str
    description: str
    evidence: EvidenceOutput | None = None
    remediation: str | None = None


class ScanReport(BaseModel):
    scanner_version: str
    scan_timestamp: str
    target_path: str
    install_kind: str | None = None
    config_path: str | None = None
    clawdbot_version: str | None = None
    config_error: str | None = None
    summary: ScanSummary
    findings: list[Finding]

    def to_dict(self) -> dict:
        return self.model_dump(exclude_none=True)

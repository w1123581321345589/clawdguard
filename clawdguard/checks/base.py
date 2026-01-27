from abc import ABC, abstractmethod
from enum import Enum
from typing import Optional
from pydantic import BaseModel


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Evidence(BaseModel):
    file: Optional[str] = None
    line: Optional[int] = None
    value: Optional[str] = None
    details: Optional[str] = None


class CheckResult(BaseModel):
    id: str
    name: str
    severity: Severity
    status: str  # "pass", "fail", "skip"
    description: str
    evidence: Optional[Evidence] = None
    remediation: Optional[str] = None


class BaseCheck(ABC):
    id: str
    name: str
    severity: Severity
    description: str
    remediation: str

    @abstractmethod
    def run(self, config_path: str, verbose: bool = False) -> CheckResult:
        pass

    def make_result(
        self,
        status: str,
        description: str,
        evidence: Optional[Evidence] = None,
        remediation: Optional[str] = None,
    ) -> CheckResult:
        return CheckResult(
            id=self.id,
            name=self.name,
            severity=self.severity,
            status=status,
            description=description,
            evidence=evidence,
            remediation=remediation or self.remediation,
        )

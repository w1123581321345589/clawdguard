from abc import ABC, abstractmethod
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel

from ..utils import load_yaml_config


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# StrEnum members compare and hash equal to their string values,
# so this works for both Severity.HIGH and "high".
SEVERITY_RANK = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}


class Evidence(BaseModel):
    file: str | None = None
    line: int | None = None
    value: str | None = None
    details: str | None = None


class CheckResult(BaseModel):
    id: str
    name: str
    severity: Severity
    status: str  # "pass", "fail", "skip"
    description: str
    evidence: Evidence | None = None
    remediation: str | None = None


class BaseCheck(ABC):
    id: str
    name: str
    severity: Severity
    description: str
    remediation: str

    @abstractmethod
    def run(self, config_path: str) -> CheckResult:
        pass

    def make_result(
        self,
        status: str,
        description: str,
        evidence: Evidence | None = None,
        remediation: str | None = None,
        severity: Severity | None = None,
    ) -> CheckResult:
        return CheckResult(
            id=self.id,
            name=self.name,
            severity=severity or self.severity,
            status=status,
            description=description,
            evidence=evidence,
            remediation=remediation or self.remediation,
        )


def section(config: dict, key: str) -> dict:
    """Return config[key] as a dict, even if the key is missing or left empty in YAML."""
    value = config.get(key)
    return value if isinstance(value, dict) else {}


class ConfigCheck(BaseCheck):
    """A check that only needs the parsed config.yaml."""

    def run(self, config_path: str) -> CheckResult:
        config = load_yaml_config(Path(config_path) / "config.yaml")
        if config is None:
            return self.make_result(status="skip", description="Config file not found or invalid")
        return self.evaluate(config)

    @abstractmethod
    def evaluate(self, config: dict) -> CheckResult:
        pass

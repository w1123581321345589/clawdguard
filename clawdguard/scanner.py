from datetime import datetime, timezone
from typing import List, Optional

from . import __version__
from .checks import ALL_CHECKS, CheckResult, Severity
from .models import ScanReport, ScanSummary, Finding, EvidenceOutput
from .utils import get_clawdbot_path, load_yaml_config


SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


class Scanner:
    def __init__(self, path: Optional[str] = None, min_severity: Optional[str] = None, verbose: bool = False):
        self.config_path = get_clawdbot_path(path)
        self.min_severity = min_severity
        self.verbose = verbose
        self.checks = ALL_CHECKS
        self.results: List[CheckResult] = []

    def target_exists(self) -> bool:
        return self.config_path.is_dir()

    def get_clawdbot_version(self) -> Optional[str]:
        config = load_yaml_config(self.config_path / "config.yaml")
        if config:
            version = config.get("version")
            return str(version) if version is not None else None
        return None

    def run(self) -> ScanReport:
        results: List[CheckResult] = []

        for check in self.checks:
            try:
                result = check.run(str(self.config_path), self.verbose)
                results.append(result)
            except Exception as e:
                results.append(CheckResult(
                    id=check.id,
                    name=check.name,
                    severity=check.severity,
                    status="skip",
                    description=f"Check failed with error: {str(e)}",
                ))

        self.results = results
        filtered_results = self._filter_by_severity(results)
        summary = self._create_summary(results)
        findings = self._create_findings(filtered_results)

        return ScanReport(
            scanner_version=__version__,
            scan_timestamp=datetime.now(timezone.utc).isoformat(),
            target_path=str(self.config_path),
            clawdbot_version=self.get_clawdbot_version(),
            summary=summary,
            findings=findings,
        )

    def _filter_by_severity(self, results: List[CheckResult]) -> List[CheckResult]:
        if not self.min_severity:
            return results

        min_level = SEVERITY_ORDER.get(Severity(self.min_severity.lower()), 3)

        return [
            r for r in results
            if SEVERITY_ORDER.get(r.severity, 3) <= min_level
        ]

    def _create_summary(self, results: List[CheckResult]) -> ScanSummary:
        counts = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "passed": 0,
            "skipped": 0,
        }

        for result in results:
            if result.status == "pass":
                counts["passed"] += 1
            elif result.status == "skip":
                counts["skipped"] += 1
            else:
                counts[result.severity.value] += 1

        if counts["critical"] > 0 or counts["high"] > 0:
            overall_status = "FAIL"
        elif counts["medium"] > 0 or counts["low"] > 0:
            overall_status = "WARN"
        elif counts["passed"] == 0:
            # Nothing was actually checked. Never report a clean bill of health
            # for an installation we could not read.
            overall_status = "INCOMPLETE"
        else:
            overall_status = "PASS"

        return ScanSummary(
            total_checks=len(results),
            critical=counts["critical"],
            high=counts["high"],
            medium=counts["medium"],
            low=counts["low"],
            passed=counts["passed"],
            skipped=counts["skipped"],
            overall_status=overall_status,
        )

    def _create_findings(self, results: List[CheckResult]) -> List[Finding]:
        findings = []

        for result in results:
            if result.status != "fail":
                continue

            evidence = None
            if result.evidence:
                evidence = EvidenceOutput(
                    file=result.evidence.file,
                    line=result.evidence.line,
                    value=result.evidence.value,
                    details=result.evidence.details,
                )

            findings.append(Finding(
                id=result.id,
                name=result.name,
                severity=result.severity.value,
                status=result.status,
                description=result.description,
                evidence=evidence,
                remediation=result.remediation,
            ))

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        findings.sort(key=lambda f: severity_order.get(f.severity, 4))

        return findings

from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .checks import ALL_CHECKS, SEVERITY_RANK, CheckResult, Severity
from .checks.openclaw import OPENCLAW_CHECKS
from .install import Install, discover, searched_locations
from .models import EvidenceOutput, Finding, ScanReport, ScanSummary
from .utils import get_clawdbot_path, load_yaml_config


class Scanner:
    def __init__(
        self,
        path: str | None = None,
        min_severity: str | None = None,
        environ: Mapping[str, str] | None = None,
    ):
        self.path = path
        self.environ = environ
        self.min_severity = min_severity
        self.install: Install | None = discover(path, environ)
        # Without a recognized install, fall back to the 0.1 behavior: run the
        # config.yaml checks against the path (they skip if nothing is there).
        if self.install is None or self.install.kind == "legacy-yaml":
            self.checks = ALL_CHECKS
        else:
            self.checks = OPENCLAW_CHECKS
        self.results: list[CheckResult] = []

    @property
    def config_path(self) -> Path:
        """The directory being scanned (the state dir, or the path that was asked for)."""
        if self.install is not None:
            return self.install.state_dir
        return get_clawdbot_path(self.path)

    def target_exists(self) -> bool:
        return self.install is not None

    def not_found_message(self) -> str:
        if self.path:
            return f"no Clawdbot, Moltbot or OpenClaw installation found at {self.config_path}"
        places = ", ".join(str(p) for p in searched_locations(self.environ))
        return f"no Clawdbot, Moltbot or OpenClaw installation found. Looked in: {places}"

    def get_clawdbot_version(self) -> str | None:
        if self.install is not None and self.install.kind != "legacy-yaml":
            meta = (self.install.config or {}).get("meta")
            version = meta.get("lastTouchedVersion") if isinstance(meta, dict) else None
            return str(version) if version else None
        config = load_yaml_config(self.config_path / "config.yaml")
        if config:
            version = config.get("version")
            return str(version) if version is not None else None
        return None

    def run(self) -> ScanReport:
        results: list[CheckResult] = []

        for check in self.checks:
            try:
                if self.checks is OPENCLAW_CHECKS:
                    result = check.run(self.install)
                else:
                    result = check.run(str(self.config_path))
                results.append(result)
            except Exception as e:  # noqa: BLE001 (one broken check shouldn't sink the scan)
                results.append(
                    CheckResult(
                        id=check.id,
                        name=check.name,
                        severity=check.severity,
                        status="skip",
                        description=f"Check failed with error: {e}",
                    )
                )

        self.results = results
        filtered_results = self._filter_by_severity(results)
        summary = self._create_summary(results)
        config_error = self.install.config_error if self.install else None
        if config_error and summary.overall_status in ("PASS", "WARN"):
            # The config could not be read, so most checks never ran. Not a pass.
            summary.overall_status = "INCOMPLETE"
        findings = self._create_findings(filtered_results)

        return ScanReport(
            scanner_version=__version__,
            scan_timestamp=datetime.now(UTC).isoformat(),
            target_path=str(self.config_path),
            install_kind=self.install.kind if self.install else None,
            config_path=str(self.install.config_path)
            if self.install and self.install.config_path
            else None,
            clawdbot_version=self.get_clawdbot_version(),
            config_error=config_error,
            summary=summary,
            findings=findings,
        )

    def _filter_by_severity(self, results: list[CheckResult]) -> list[CheckResult]:
        if not self.min_severity:
            return results

        min_level = SEVERITY_RANK[Severity(self.min_severity.lower())]
        return [r for r in results if SEVERITY_RANK[r.severity] <= min_level]

    def _create_summary(self, results: list[CheckResult]) -> ScanSummary:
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
            # Every check skipped: we couldn't read anything, so don't call it a pass.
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

    def _create_findings(self, results: list[CheckResult]) -> list[Finding]:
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

            findings.append(
                Finding(
                    id=result.id,
                    name=result.name,
                    severity=result.severity.value,
                    status=result.status,
                    description=result.description,
                    evidence=evidence,
                    remediation=result.remediation,
                )
            )

        findings.sort(key=lambda f: SEVERITY_RANK[f.severity])
        return findings

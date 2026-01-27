import re
from pathlib import Path
from typing import List, Tuple
from .base import BaseCheck, CheckResult, Severity, Evidence
from ..utils import read_file_content


CREDENTIAL_PATTERNS = [
    (r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\']?([a-zA-Z0-9_-]{20,})', "API Key"),
    (r'(?i)(secret|token|password|passwd|pwd)\s*[=:]\s*["\']?([^\s"\']{8,})', "Secret/Token"),
    (r'sk-[a-zA-Z0-9]{48,}', "OpenAI API Key"),
    (r'sk-ant-[a-zA-Z0-9-]{90,}', "Anthropic API Key"),
    (r'ghp_[a-zA-Z0-9]{36}', "GitHub Personal Access Token"),
    (r'gho_[a-zA-Z0-9]{36}', "GitHub OAuth Token"),
    (r'glpat-[a-zA-Z0-9-]{20,}', "GitLab Personal Access Token"),
    (r'xox[baprs]-[a-zA-Z0-9-]+', "Slack Token"),
    (r'AKIA[0-9A-Z]{16}', "AWS Access Key"),
]


def scan_for_credentials(content: str) -> List[Tuple[str, str]]:
    findings = []
    for pattern, name in CREDENTIAL_PATTERNS:
        matches = re.findall(pattern, content)
        if matches:
            if isinstance(matches[0], tuple):
                for match in matches:
                    findings.append((name, f"{match[0]}=***"))
            else:
                for match in matches:
                    masked = match[:8] + "***" if len(match) > 8 else "***"
                    findings.append((name, masked))
    return findings


class PlaintextCredentialsCheck(BaseCheck):
    id = "plaintext-credentials"
    name = "Plaintext Credentials"
    severity = Severity.CRITICAL
    description = "API keys or tokens stored in plaintext"
    remediation = "Use environment variables or a secrets manager"

    def run(self, config_path: str, verbose: bool = False) -> CheckResult:
        config_dir = Path(config_path)
        all_findings = []
        files_scanned = []
        
        files_to_scan = [
            config_dir / "config.yaml",
            config_dir / "credentials.json",
            config_dir / "state.json",
        ]
        
        for file_path in files_to_scan:
            content = read_file_content(file_path)
            if content:
                files_scanned.append(file_path.name)
                findings = scan_for_credentials(content)
                for finding in findings:
                    all_findings.append((file_path.name, finding[0], finding[1]))
        
        if not files_scanned:
            return self.make_result(
                status="skip",
                description="No configuration files found to scan",
            )
        
        if all_findings:
            finding_count = len(all_findings)
            files_with_creds = list(set(f[0] for f in all_findings))
            return self.make_result(
                status="fail",
                description=f"Found {finding_count} potential credential(s) in plaintext",
                evidence=Evidence(
                    file=", ".join(files_with_creds),
                    details=f"Credentials found: {', '.join(f[1] for f in all_findings[:3])}{'...' if len(all_findings) > 3 else ''}",
                ),
            )
        
        return self.make_result(
            status="pass",
            description=f"No plaintext credentials found in {', '.join(files_scanned)}",
        )

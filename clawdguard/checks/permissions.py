from pathlib import Path
from ..utils import check_file_permissions, check_directory_permissions, expand_path
from .base import BaseCheck, CheckResult, Severity, Evidence


class WorldReadableConfigCheck(BaseCheck):
    id = "world-readable-config"
    name = "World-Readable Config"
    severity = Severity.HIGH
    description = "Config files readable by all users"
    remediation = "Run: chmod 600 ~/.clawdbot/*"

    def run(self, config_path: str, verbose: bool = False) -> CheckResult:
        config_dir = Path(config_path)
        
        if not config_dir.exists():
            return self.make_result(
                status="skip",
                description="Config directory not found",
            )
        
        insecure_files = []
        files_to_check = ["config.yaml", "credentials.json", "state.json"]
        files_found = 0

        for filename in files_to_check:
            file_path = config_dir / filename
            if file_path.exists():
                files_found += 1
                is_secure, perms = check_file_permissions(file_path)
                if not is_secure:
                    insecure_files.append((filename, perms))

        if files_found == 0:
            return self.make_result(
                status="skip",
                description="No config files found to check",
            )

        if insecure_files:
            file_details = ", ".join(f"{f[0]} ({f[1]})" for f in insecure_files)
            return self.make_result(
                status="fail",
                description=f"Config files have insecure permissions",
                evidence=Evidence(
                    file=", ".join(f[0] for f in insecure_files),
                    details=f"Insecure files: {file_details}. Should be 600",
                ),
            )
        
        return self.make_result(
            status="pass",
            description="Config files have secure permissions",
        )


class WorldReadableMemoryCheck(BaseCheck):
    id = "world-readable-memory"
    name = "World-Readable Memory"
    severity = Severity.HIGH
    description = "Memory/context files readable by all users"
    remediation = "Run: chmod 600 ~/clawd/memory/*"

    def run(self, config_path: str, verbose: bool = False) -> CheckResult:
        memory_path = expand_path("~/clawd/memory")
        
        if not memory_path.exists():
            return self.make_result(
                status="skip",
                description="Memory directory not found",
            )
        
        is_secure, _, insecure_files = check_directory_permissions(memory_path)
        
        if not is_secure:
            file_details = ", ".join(f"{f[0]} ({f[1]})" for f in insecure_files[:3])
            more = f" and {len(insecure_files) - 3} more" if len(insecure_files) > 3 else ""
            return self.make_result(
                status="fail",
                description=f"Memory files have insecure permissions",
                evidence=Evidence(
                    file="~/clawd/memory/",
                    details=f"Insecure files: {file_details}{more}",
                ),
            )
        
        return self.make_result(
            status="pass",
            description="Memory files have secure permissions",
        )


class ExposedLogsCheck(BaseCheck):
    id = "exposed-logs"
    name = "Exposed Log Files"
    severity = Severity.MEDIUM
    description = "Log files may contain sensitive data and are accessible"
    remediation = "Secure log directory permissions, configure log rotation"

    def run(self, config_path: str, verbose: bool = False) -> CheckResult:
        logs_path = Path(config_path) / "logs"
        
        if not logs_path.exists():
            return self.make_result(
                status="skip",
                description="Logs directory not found",
            )
        
        is_secure, _, insecure_files = check_directory_permissions(logs_path)
        
        if not is_secure:
            file_details = ", ".join(f"{f[0]} ({f[1]})" for f in insecure_files[:3])
            more = f" and {len(insecure_files) - 3} more" if len(insecure_files) > 3 else ""
            return self.make_result(
                status="fail",
                description=f"Log files have insecure permissions",
                evidence=Evidence(
                    file="~/.clawdbot/logs/",
                    details=f"Insecure files: {file_details}{more}",
                ),
            )
        
        return self.make_result(
            status="pass",
            description="Log files have secure permissions or directory is empty",
        )

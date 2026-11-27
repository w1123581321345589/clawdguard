from .base import CheckResult, ConfigCheck, Evidence, Severity, section

DANGEROUS_TOOLS = ["shell", "bash", "execute", "file_write", "write_file", "sudo", "rm", "delete"]


class PermissiveToolsCheck(ConfigCheck):
    id = "permissive-tools"
    name = "Overly Permissive Tools"
    severity = Severity.MEDIUM
    description = "Dangerous tools enabled without restrictions"
    remediation = "Disable unused tools, add restrictions to dangerous ones"

    def evaluate(self, config: dict) -> CheckResult:
        tools = section(config, "tools")
        enabled = tools.get("enabled") or []
        restrictions = tools.get("restrictions") or {}

        if not isinstance(enabled, list):
            enabled = []

        dangerous = [
            tool for tool in enabled if any(word in str(tool).lower() for word in DANGEROUS_TOOLS)
        ]
        unrestricted = [tool for tool in dangerous if tool not in restrictions]

        if unrestricted:
            return self.make_result(
                status="fail",
                description="Dangerous tools enabled without restrictions",
                evidence=Evidence(
                    file="config.yaml",
                    details=f"Unrestricted dangerous tools: {', '.join(map(str, unrestricted))}",
                ),
            )

        return self.make_result(status="pass", description="No unrestricted dangerous tools found")


class NoRateLimitCheck(ConfigCheck):
    id = "no-rate-limit"
    name = "No Rate Limiting"
    severity = Severity.MEDIUM
    description = "No rate limiting configured on gateway"
    remediation = "Configure rate limiting in gateway settings"

    def evaluate(self, config: dict) -> CheckResult:
        limits = [section(config, "rate_limit"), section(section(config, "gateway"), "rate_limit")]

        if not any(lim.get("enabled") or lim.get("requests_per_minute") for lim in limits):
            return self.make_result(
                status="fail",
                description="No rate limiting configured on gateway",
                evidence=Evidence(
                    file="config.yaml", details="rate_limit section missing or disabled"
                ),
            )

        return self.make_result(status="pass", description="Rate limiting is configured")

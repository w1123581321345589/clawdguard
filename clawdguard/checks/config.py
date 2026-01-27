from pathlib import Path
from .base import BaseCheck, CheckResult, Severity, Evidence
from ..utils import load_yaml_config


DANGEROUS_TOOLS = [
    "shell",
    "bash",
    "execute",
    "file_write",
    "write_file",
    "sudo",
    "rm",
    "delete",
]


class PermissiveToolsCheck(BaseCheck):
    id = "permissive-tools"
    name = "Overly Permissive Tools"
    severity = Severity.MEDIUM
    description = "Dangerous tools enabled without restrictions"
    remediation = "Disable unused tools, add restrictions to dangerous ones"

    def run(self, config_path: str, verbose: bool = False) -> CheckResult:
        config_file = Path(config_path) / "config.yaml"
        config = load_yaml_config(config_file)
        
        if config is None:
            return self.make_result(
                status="skip",
                description="Config file not found or invalid",
            )
        
        tools = config.get("tools", {})
        enabled_tools = tools.get("enabled", [])
        
        if isinstance(enabled_tools, list):
            dangerous_enabled = []
            for tool in enabled_tools:
                tool_name = tool.lower() if isinstance(tool, str) else str(tool).lower()
                for dangerous in DANGEROUS_TOOLS:
                    if dangerous in tool_name:
                        dangerous_enabled.append(tool)
                        break
            
            if dangerous_enabled:
                restrictions = tools.get("restrictions", {})
                unrestricted = [t for t in dangerous_enabled if t not in restrictions]
                
                if unrestricted:
                    return self.make_result(
                        status="fail",
                        description=f"Dangerous tools enabled without restrictions",
                        evidence=Evidence(
                            file="config.yaml",
                            details=f"Unrestricted dangerous tools: {', '.join(unrestricted)}",
                        ),
                    )
        
        return self.make_result(
            status="pass",
            description="No unrestricted dangerous tools found",
        )


class NoRateLimitCheck(BaseCheck):
    id = "no-rate-limit"
    name = "No Rate Limiting"
    severity = Severity.MEDIUM
    description = "No rate limiting configured on gateway"
    remediation = "Configure rate limiting in gateway settings"

    def run(self, config_path: str, verbose: bool = False) -> CheckResult:
        config_file = Path(config_path) / "config.yaml"
        config = load_yaml_config(config_file)
        
        if config is None:
            return self.make_result(
                status="skip",
                description="Config file not found or invalid",
            )
        
        rate_limit = config.get("rate_limit", {})
        gateway_rate_limit = config.get("gateway", {}).get("rate_limit", {})
        
        rate_limit_enabled = (
            rate_limit.get("enabled", False) or 
            gateway_rate_limit.get("enabled", False) or
            rate_limit.get("requests_per_minute") or
            gateway_rate_limit.get("requests_per_minute")
        )
        
        if not rate_limit_enabled:
            return self.make_result(
                status="fail",
                description="No rate limiting configured on gateway",
                evidence=Evidence(
                    file="config.yaml",
                    details="rate_limit section missing or disabled",
                ),
            )
        
        return self.make_result(
            status="pass",
            description="Rate limiting is configured",
        )

from pathlib import Path
from typing import Optional
from .base import BaseCheck, CheckResult, Severity, Evidence
from ..utils import load_yaml_config


class ExposedGatewayCheck(BaseCheck):
    id = "exposed-gateway"
    name = "Exposed Gateway"
    severity = Severity.CRITICAL
    description = "Gateway bound to 0.0.0.0 instead of 127.0.0.1"
    remediation = "Set gateway.host to '127.0.0.1' in ~/.clawdbot/config.yaml"

    def run(self, config_path: str, verbose: bool = False) -> CheckResult:
        config_file = Path(config_path) / "config.yaml"
        config = load_yaml_config(config_file)
        
        if config is None:
            return self.make_result(
                status="skip",
                description="Config file not found or invalid",
            )
        
        gateway = config.get("gateway", {})
        host = gateway.get("host", "127.0.0.1")
        
        if host == "0.0.0.0":
            return self.make_result(
                status="fail",
                description="Gateway bound to 0.0.0.0 - accessible from any network",
                evidence=Evidence(
                    file="config.yaml",
                    value=f"host: {host}",
                    details="Gateway is exposed to all network interfaces",
                ),
            )
        
        return self.make_result(
            status="pass",
            description=f"Gateway properly bound to {host}",
        )


class NoAuthCheck(BaseCheck):
    id = "no-auth"
    name = "No Authentication"
    severity = Severity.CRITICAL
    description = "Gateway has no authentication configured"
    remediation = "Enable authentication in gateway config"

    def run(self, config_path: str, verbose: bool = False) -> CheckResult:
        config_file = Path(config_path) / "config.yaml"
        config = load_yaml_config(config_file)
        
        if config is None:
            return self.make_result(
                status="skip",
                description="Config file not found or invalid",
            )
        
        auth = config.get("auth", {})
        gateway_auth = config.get("gateway", {}).get("auth", {})
        
        auth_enabled = auth.get("enabled", False) or gateway_auth.get("enabled", False)
        
        if not auth_enabled:
            return self.make_result(
                status="fail",
                description="No authentication configured for gateway",
                evidence=Evidence(
                    file="config.yaml",
                    details="auth.enabled is false or missing",
                ),
            )
        
        return self.make_result(
            status="pass",
            description="Authentication is enabled",
        )


class NoTLSCheck(BaseCheck):
    id = "no-tls"
    name = "No TLS/SSL"
    severity = Severity.HIGH
    description = "Gateway not using TLS encryption"
    remediation = "Configure TLS certificates for the gateway"

    def run(self, config_path: str, verbose: bool = False) -> CheckResult:
        config_file = Path(config_path) / "config.yaml"
        config = load_yaml_config(config_file)
        
        if config is None:
            return self.make_result(
                status="skip",
                description="Config file not found or invalid",
            )
        
        gateway = config.get("gateway", {})
        tls = gateway.get("tls", {})
        
        tls_enabled = tls.get("enabled", False)
        cert_file = tls.get("cert_file") or tls.get("cert")
        key_file = tls.get("key_file") or tls.get("key")
        
        if not tls_enabled and not (cert_file and key_file):
            return self.make_result(
                status="fail",
                description="TLS/SSL is not configured for the gateway",
                evidence=Evidence(
                    file="config.yaml",
                    details="gateway.tls section missing or disabled",
                ),
            )
        
        return self.make_result(
            status="pass",
            description="TLS is configured for the gateway",
        )


class DefaultPortCheck(BaseCheck):
    id = "default-port"
    name = "Default Port Exposed"
    severity = Severity.LOW
    description = "Using default port 18789 which is easily scannable"
    remediation = "Consider using a non-standard port"

    def run(self, config_path: str, verbose: bool = False) -> CheckResult:
        config_file = Path(config_path) / "config.yaml"
        config = load_yaml_config(config_file)
        
        if config is None:
            return self.make_result(
                status="skip",
                description="Config file not found or invalid",
            )
        
        gateway = config.get("gateway", {})
        port = gateway.get("port", 18789)
        
        if port == 18789:
            return self.make_result(
                status="fail",
                description="Using default port 18789 which is easily scannable",
                evidence=Evidence(
                    file="config.yaml",
                    value=f"port: {port}",
                    details="Attackers scan for default Clawdbot ports",
                ),
            )
        
        return self.make_result(
            status="pass",
            description=f"Using non-default port {port}",
        )

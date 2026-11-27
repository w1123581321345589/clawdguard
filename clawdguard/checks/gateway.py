from .base import CheckResult, ConfigCheck, Evidence, Severity, section

DEFAULT_PORT = 18789


class ExposedGatewayCheck(ConfigCheck):
    id = "exposed-gateway"
    name = "Exposed Gateway"
    severity = Severity.CRITICAL
    description = "Gateway bound to 0.0.0.0 instead of 127.0.0.1"
    remediation = "Set gateway.host to '127.0.0.1' in ~/.clawdbot/config.yaml"

    def evaluate(self, config: dict) -> CheckResult:
        host = section(config, "gateway").get("host", "127.0.0.1")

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

        return self.make_result(status="pass", description=f"Gateway properly bound to {host}")


class NoAuthCheck(ConfigCheck):
    id = "no-auth"
    name = "No Authentication"
    severity = Severity.CRITICAL
    description = "Gateway has no authentication configured"
    remediation = "Enable authentication in gateway config"

    def evaluate(self, config: dict) -> CheckResult:
        auth = section(config, "auth")
        gateway_auth = section(section(config, "gateway"), "auth")

        if not (auth.get("enabled") or gateway_auth.get("enabled")):
            return self.make_result(
                status="fail",
                description="No authentication configured for gateway",
                evidence=Evidence(file="config.yaml", details="auth.enabled is false or missing"),
            )

        return self.make_result(status="pass", description="Authentication is enabled")


class NoTLSCheck(ConfigCheck):
    id = "no-tls"
    name = "No TLS/SSL"
    severity = Severity.HIGH
    description = "Gateway not using TLS encryption"
    remediation = "Configure TLS certificates for the gateway"

    def evaluate(self, config: dict) -> CheckResult:
        tls = section(section(config, "gateway"), "tls")
        cert_file = tls.get("cert_file") or tls.get("cert")
        key_file = tls.get("key_file") or tls.get("key")

        if not tls.get("enabled") and not (cert_file and key_file):
            return self.make_result(
                status="fail",
                description="TLS/SSL is not configured for the gateway",
                evidence=Evidence(
                    file="config.yaml", details="gateway.tls section missing or disabled"
                ),
            )

        return self.make_result(status="pass", description="TLS is configured for the gateway")


class DefaultPortCheck(ConfigCheck):
    id = "default-port"
    name = "Default Port Exposed"
    severity = Severity.LOW
    description = f"Using default port {DEFAULT_PORT} which is easily scannable"
    remediation = "Consider using a non-standard port"

    def evaluate(self, config: dict) -> CheckResult:
        port = section(config, "gateway").get("port", DEFAULT_PORT)

        if port == DEFAULT_PORT:
            return self.make_result(
                status="fail",
                description=self.description,
                evidence=Evidence(
                    file="config.yaml",
                    value=f"port: {port}",
                    details="Attackers scan for default Clawdbot ports",
                ),
            )

        return self.make_result(status="pass", description=f"Using non-default port {port}")

"""Checks for real Clawdbot, Moltbot and OpenClaw installs.

Most checks correspond to a finding in the platform's own security audit
(src/security/audit*.ts), noted on the class, so results are easy to cross-check.
Built-in "critical" maps to CRITICAL and "warn" maps to MEDIUM.
"""

import os
import shlex
import stat
from abc import abstractmethod
from pathlib import Path

from clawdguard import install as inst
from clawdguard.install import Install

from .base import BaseCheck, CheckResult, Evidence, Severity
from .credentials import scan_for_credentials

DEFAULT_PORT = 18789
MIN_TOKEN_LENGTH = 24
# Bind modes that keep the gateway on 127.0.0.1. "tailnet" falls back to loopback
# only when no Tailscale address exists, so it counts as exposed.
LOOPBACK_BINDS = {"loopback"}


def _section(data: dict | None, key: str) -> dict:
    value = (data or {}).get(key)
    return value if isinstance(value, dict) else {}


def _gateway(install: Install) -> dict:
    return _section(install.config, "gateway")


def _bind(install: Install) -> str:
    bind = _gateway(install).get("bind")
    return bind if isinstance(bind, str) and bind else "loopback"


def _is_exposed(install: Install) -> bool:
    return _bind(install) not in LOOPBACK_BINDS


LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _on_network(install: Install) -> bool:
    """True when the gateway listens on a LAN-reachable address.

    "auto" resolves to loopback whenever loopback exists, and "tailnet" traffic is
    already encrypted by Tailscale, so neither needs TLS from the gateway itself.
    """
    bind = _bind(install)
    if bind == "lan":
        return True
    if bind == "custom":
        host = _gateway(install).get("customBindHost")
        host = host.strip() if isinstance(host, str) else ""
        return host not in LOOPBACK_HOSTS and not host.startswith("127.")
    return False


def _explicit_auth_mode(install: Install) -> str | None:
    mode = _section(_gateway(install), "auth").get("mode")
    return mode if isinstance(mode, str) and mode else None


def _has_shared_secret(install: Install, auth: "inst.GatewayAuth") -> bool:
    """Mirror hasSharedSecret in src/security/audit-gateway-config.ts."""
    token_set = bool(auth.token) or auth.token_source == "secretref"
    password_set = bool(auth.password) or auth.password_source == "secretref"
    explicit = _explicit_auth_mode(install)
    if explicit == "token":
        return token_set
    if explicit == "password":
        return password_set
    if explicit in ("none", "trusted-proxy"):
        return False
    return token_set or password_set


def _has_gateway_auth(install: Install, auth: "inst.GatewayAuth") -> bool:
    return (
        _has_shared_secret(install, auth)
        or (_explicit_auth_mode(install) or auth.mode) == "trusted-proxy"
    )


def _mode_bits(path: Path) -> int | None:
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None


def _octal(bits: int) -> str:
    return format(bits, "03o")


class InstallCheck(BaseCheck):
    """A check that runs against a loaded Install instead of a directory path."""

    @abstractmethod
    def run(self, install: Install) -> CheckResult:  # type: ignore[override]
        pass


class ConfigInstallCheck(InstallCheck):
    """Skips cleanly when the config file exists but could not be parsed."""

    def run(self, install: Install) -> CheckResult:  # type: ignore[override]
        if install.config is None and install.config_error:
            return self.make_result(
                status="skip", description=f"Config could not be read: {install.config_error}"
            )
        return self.evaluate(install)

    @abstractmethod
    def evaluate(self, install: Install) -> CheckResult:
        pass


class PermissionInstallCheck(InstallCheck):
    # When set, a failure's fix names the exact command, e.g. "chmod 600 ~/.openclaw/openclaw.json".
    chmod_mode: str | None = None

    def run(self, install: Install) -> CheckResult:  # type: ignore[override]
        if os.name == "nt":
            return self.make_result(
                status="skip", description="File permission checks do not apply on Windows"
            )
        result = self.evaluate(install)
        target = self.chmod_target(install, result)
        if (
            result.status == "fail"
            and self.chmod_mode
            and target
            and result.remediation == self.remediation
        ):
            result.remediation = f"Run: chmod {self.chmod_mode} {shlex.quote(str(target))}"
        return result

    def chmod_target(self, install: Install, result: CheckResult) -> Path | None:
        return None

    @abstractmethod
    def evaluate(self, install: Install) -> CheckResult:
        pass


# gateway.bind_no_auth
class ExposedGatewayCheck(ConfigInstallCheck):
    id = "exposed-gateway"
    name = "Exposed Gateway"
    severity = Severity.CRITICAL
    description = "Gateway binds beyond loopback without auth"
    remediation = "Set gateway.auth (a long token is recommended) or set gateway.bind to loopback"

    def evaluate(self, install: Install) -> CheckResult:
        bind = _bind(install)
        auth = inst.resolve_gateway_auth(install)

        if _is_exposed(install) and not _has_gateway_auth(install, auth):
            return self.make_result(
                status="fail",
                description=f'gateway.bind is "{bind}" and no token or password is set',
                evidence=Evidence(
                    file=_config_name(install),
                    value=f"gateway.bind: {bind}",
                    details="Anyone who can reach the port can control the agent",
                ),
            )

        if _is_exposed(install):
            return self.make_result(
                status="pass",
                description=f'gateway.bind is "{bind}" with {auth.mode} auth',
            )
        return self.make_result(status="pass", description="Gateway is bound to loopback")


# gateway.tailscale_funnel
class PublicFunnelCheck(ConfigInstallCheck):
    id = "public-funnel"
    name = "Tailscale Funnel Enabled"
    severity = Severity.CRITICAL
    description = "Gateway is published to the public internet through Tailscale Funnel"
    remediation = 'Set gateway.tailscale.mode to "serve" (tailnet only) or "off"'

    def evaluate(self, install: Install) -> CheckResult:
        mode = _section(_gateway(install), "tailscale").get("mode") or "off"

        if mode == "funnel":
            return self.make_result(
                status="fail",
                description="Tailscale Funnel exposes the gateway to the internet",
                evidence=Evidence(
                    file=_config_name(install), value="gateway.tailscale.mode: funnel"
                ),
            )

        return self.make_result(status="pass", description=f"Tailscale mode is {mode}")


# gateway.control_ui.insecure_auth
class InsecureControlUiCheck(ConfigInstallCheck):
    id = "insecure-control-ui"
    name = "Insecure Control UI Auth"
    severity = Severity.MEDIUM
    description = "Control UI accepts token-only auth over plain HTTP or skips device auth"
    remediation = (
        "Remove gateway.controlUi.allowInsecureAuth and dangerouslyDisableDeviceAuth; "
        "use HTTPS (Tailscale Serve) or localhost"
    )

    def evaluate(self, install: Install) -> CheckResult:
        ui = _section(_gateway(install), "controlUi")
        flags = [
            name
            for name in ("allowInsecureAuth", "dangerouslyDisableDeviceAuth")
            if ui.get(name) is True
        ]

        if flags:
            return self.make_result(
                status="fail",
                description="Control UI auth protections are turned off",
                evidence=Evidence(
                    file=_config_name(install),
                    details=", ".join(f"gateway.controlUi.{f}: true" for f in flags),
                ),
            )

        return self.make_result(status="pass", description="Control UI auth protections are on")


# gateway.token_too_short
class WeakGatewayTokenCheck(ConfigInstallCheck):
    id = "weak-gateway-token"
    name = "Short Gateway Token"
    severity = Severity.MEDIUM
    description = f"Gateway token is shorter than {MIN_TOKEN_LENGTH} characters"
    remediation = "Use a long random token, for example: openssl rand -hex 32"

    def evaluate(self, install: Install) -> CheckResult:
        auth = inst.resolve_gateway_auth(install)
        token = auth.token.strip() if isinstance(auth.token, str) else ""

        if auth.mode != "token" or not token:
            return self.make_result(status="pass", description="No plain gateway token to check")

        if len(token) < MIN_TOKEN_LENGTH:
            return self.make_result(
                status="fail",
                description=f"Gateway token is {len(token)} characters",
                evidence=Evidence(
                    details=f"Token source: {auth.token_source or 'unknown'} "
                    f"(minimum {MIN_TOKEN_LENGTH} characters)",
                ),
            )

        return self.make_result(status="pass", description="Gateway token length is fine")


# config.secrets.gateway_password_in_config, plus provider API keys in the config file
class PlaintextCredentialsCheck(ConfigInstallCheck):
    id = "plaintext-credentials"
    name = "Plaintext Credentials"
    severity = Severity.CRITICAL
    description = "API keys or the gateway password stored in the config file"
    remediation = "Move secrets to the .env file next to the config or to environment variables"

    def evaluate(self, install: Install) -> CheckResult:
        keys = []
        if install.config_path and install.config_path.is_file():
            try:
                text = install.config_path.read_text(errors="replace")
            except OSError:
                text = ""
            # The generic token/password pattern would flag the gateway token, which is
            # meant to live in the config. Only real API keys count here.
            keys = [name for name, _ in scan_for_credentials(text) if name != "Secret/Token"]

        password = _section(_gateway(install), "auth").get("password")
        password_in_config = (
            isinstance(password, str)
            and password.strip() != ""
            and not (password.strip().startswith("${") and password.strip().endswith("}"))
        )

        if keys:
            names = ", ".join(sorted(set(keys)))
            return self.make_result(
                status="fail",
                description=f"Found {len(keys)} API key(s) in the config file",
                evidence=Evidence(
                    file=_config_name(install),
                    details=f"Key types: {names}. ClawdGuard's own rule; the built-in audit has no API key check",
                ),
            )

        if password_in_config:
            return self.make_result(
                status="fail",
                severity=Severity.MEDIUM,
                description="Gateway password is stored in the config file",
                evidence=Evidence(
                    file=_config_name(install),
                    details="gateway.auth.password (built-in: config.secrets.gateway_password_in_config)",
                ),
                remediation="Set the gateway password with an environment variable instead",
            )

        return self.make_result(status="pass", description="No plaintext secrets in the config")


# gateway TLS, flagged only when the gateway is reachable from other machines
class NoTLSCheck(ConfigInstallCheck):
    id = "no-tls"
    name = "No TLS/SSL"
    severity = Severity.HIGH
    description = "Exposed gateway sends its token over plain HTTP"
    remediation = "Set gateway.tls.enabled to true or publish through Tailscale Serve"

    def evaluate(self, install: Install) -> CheckResult:
        gateway = _gateway(install)
        tls_on = _section(gateway, "tls").get("enabled") is True
        serve = _section(gateway, "tailscale").get("mode") == "serve"

        if _on_network(install) and not tls_on and not serve:
            return self.make_result(
                status="fail",
                description=f'gateway.bind is "{_bind(install)}" without TLS',
                evidence=Evidence(file=_config_name(install), details="gateway.tls.enabled is off"),
            )

        if not _on_network(install):
            bind = _bind(install)
            reason = {
                "auto": '"auto" binds to loopback when it is available',
                "tailnet": "Tailscale encrypts tailnet traffic",
            }.get(bind, "Loopback only, TLS not needed")
            return self.make_result(status="pass", description=reason)
        return self.make_result(status="pass", description="Traffic to the gateway is encrypted")


# logging.redact_off
class LogRedactionOffCheck(ConfigInstallCheck):
    id = "log-redaction-off"
    name = "Log Redaction Off"
    severity = Severity.MEDIUM
    description = "Sensitive values are written to logs unredacted"
    remediation = "Remove logging.redactSensitive or set it to a value other than off"

    def evaluate(self, install: Install) -> CheckResult:
        if _section(install.config, "logging").get("redactSensitive") == "off":
            return self.make_result(
                status="fail",
                description="logging.redactSensitive is off",
                evidence=Evidence(file=_config_name(install), value="logging.redactSensitive: off"),
            )
        return self.make_result(status="pass", description="Log redaction is on")


# fs.config.*
class ConfigPermissionsCheck(PermissionInstallCheck):
    id = "config-permissions"
    name = "Config File Permissions"
    severity = Severity.CRITICAL
    description = "Config file can be read or changed by other users"
    remediation = "Run: chmod 600 on the config file"
    chmod_mode = "600"

    def chmod_target(self, install: Install, result: CheckResult) -> Path | None:
        return install.config_path

    def evaluate(self, install: Install) -> CheckResult:
        path = install.config_path
        if path is None or not path.exists():
            return self.make_result(status="skip", description="No config file found")

        bits = _mode_bits(path)
        if bits is None:
            return self.make_result(status="skip", description="Could not read config file mode")

        evidence = Evidence(file=path.name, value=f"mode {_octal(bits)}")
        if bits & (stat.S_IWGRP | stat.S_IWOTH):
            return self.make_result(
                status="fail",
                description="Other users can change the config file",
                evidence=evidence,
            )
        if bits & stat.S_IROTH:
            return self.make_result(
                status="fail",
                description="Every user on this machine can read the config file",
                evidence=evidence,
            )
        if bits & stat.S_IRGRP:
            return self.make_result(
                status="fail",
                severity=Severity.MEDIUM,
                description="Group members can read the config file",
                evidence=evidence,
            )
        if path.is_symlink():
            return self.make_result(
                status="fail",
                severity=Severity.MEDIUM,
                description="Config file is a symlink",
                evidence=Evidence(file=path.name, details=f"Points to {path.resolve()}"),
                remediation="Replace the symlink with a regular file you own",
            )

        return self.make_result(status="pass", description=f"Config file mode is {_octal(bits)}")


# fs.state_dir.*
class StateDirPermissionsCheck(PermissionInstallCheck):
    id = "state-dir-permissions"
    name = "State Directory Permissions"
    severity = Severity.CRITICAL
    description = "State directory can be read or changed by other users"
    remediation = "Run: chmod 700 on the state directory"
    chmod_mode = "700"

    def chmod_target(self, install: Install, result: CheckResult) -> Path | None:
        return install.state_dir

    def evaluate(self, install: Install) -> CheckResult:
        bits = _mode_bits(install.state_dir)
        if bits is None:
            return self.make_result(status="skip", description="State directory not found")

        # fs.state_dir.symlink
        if install.state_dir.is_symlink():
            return self.make_result(
                status="fail",
                severity=Severity.MEDIUM,
                description="State directory is a symlink",
                evidence=Evidence(
                    file=str(install.state_dir), details=f"Points to {install.state_dir.resolve()}"
                ),
                remediation="Replace the symlink with a directory you own",
            )

        evidence = Evidence(file=str(install.state_dir), value=f"mode {_octal(bits)}")
        if bits & stat.S_IWOTH:
            return self.make_result(
                status="fail",
                description="Every user on this machine can write to the state directory",
                evidence=evidence,
            )
        if bits & stat.S_IWGRP:
            return self.make_result(
                status="fail",
                severity=Severity.MEDIUM,
                description="Group members can write to the state directory",
                evidence=evidence,
            )
        if bits & (stat.S_IRGRP | stat.S_IROTH):
            return self.make_result(
                status="fail",
                severity=Severity.MEDIUM,
                description="Other users can list the state directory",
                evidence=evidence,
            )

        return self.make_result(
            status="pass", description=f"State directory mode is {_octal(bits)}"
        )


# fs.credentials_dir.*
class CredentialsPermissionsCheck(PermissionInstallCheck):
    id = "credentials-permissions"
    name = "Credentials Directory Permissions"
    severity = Severity.CRITICAL
    description = "Stored OAuth credentials can be read or changed by other users"
    remediation = "Run: chmod 700 on the credentials directory"
    chmod_mode = "700"

    def chmod_target(self, install: Install, result: CheckResult) -> Path | None:
        return Path(result.evidence.file) if result.evidence and result.evidence.file else None

    def evaluate(self, install: Install) -> CheckResult:
        override = install.env.get("OPENCLAW_OAUTH_DIR") or install.env.get("CLAWDBOT_OAUTH_DIR")
        path = Path(override).expanduser() if override else install.state_dir / "credentials"

        bits = _mode_bits(path)
        if bits is None:
            return self.make_result(status="skip", description="No credentials directory found")

        evidence = Evidence(file=str(path), value=f"mode {_octal(bits)}")
        if bits & (stat.S_IWGRP | stat.S_IWOTH):
            return self.make_result(
                status="fail",
                description="Other users can change stored credentials",
                evidence=evidence,
            )
        if bits & (stat.S_IRGRP | stat.S_IROTH):
            return self.make_result(
                status="fail",
                severity=Severity.MEDIUM,
                description="Other users can read the credentials directory",
                evidence=evidence,
            )

        return self.make_result(
            status="pass", description=f"Credentials directory mode is {_octal(bits)}"
        )


# fs.log_file.perms_readable
class ExposedLogsCheck(PermissionInstallCheck):
    id = "exposed-logs"
    name = "Exposed Log Files"
    severity = Severity.MEDIUM
    description = "Log files can be read by other users"
    remediation = "Run: chmod 600 on the log files"

    def evaluate(self, install: Install) -> CheckResult:
        logs = inst.log_paths(install)
        if not logs:
            return self.make_result(status="skip", description="No log files found")

        readable = []
        for log in logs:
            bits = _mode_bits(log)
            if bits is not None and bits & (stat.S_IRGRP | stat.S_IROTH):
                readable.append(f"{log.name} ({_octal(bits)})")

        if readable:
            more = f" and {len(readable) - 3} more" if len(readable) > 3 else ""
            return self.make_result(
                status="fail",
                description=f"{len(readable)} log file(s) readable by other users",
                evidence=Evidence(file=str(logs[0].parent), details=", ".join(readable[:3]) + more),
            )

        return self.make_result(status="pass", description="Log files are private")


# ClawdGuard's own check: the platform audit does not look at agent memory
class WorldReadableMemoryCheck(PermissionInstallCheck):
    id = "world-readable-memory"
    name = "World-Readable Memory"
    severity = Severity.HIGH
    description = "Agent memory files can be read by other users"
    remediation = "Run: chmod 600 on the files in the workspace memory folder"

    def evaluate(self, install: Install) -> CheckResult:
        memory = inst.workspace_dir(install) / "memory"
        if not memory.is_dir():
            return self.make_result(status="skip", description="Memory directory not found")

        readable = []
        for item in sorted(memory.rglob("*")):
            if item.is_file():
                bits = _mode_bits(item)
                if bits is not None and bits & (stat.S_IRGRP | stat.S_IROTH):
                    readable.append(f"{item.name} ({_octal(bits)})")

        if readable:
            more = f" and {len(readable) - 3} more" if len(readable) > 3 else ""
            return self.make_result(
                status="fail",
                description=f"{len(readable)} memory file(s) readable by other users",
                evidence=Evidence(file=str(memory), details=", ".join(readable[:3]) + more),
            )

        return self.make_result(status="pass", description="Memory files are private")


# gateway.loopback_no_auth (current OpenClaw audit only)
class LoopbackNoAuthCheck(ConfigInstallCheck):
    id = "loopback-no-auth"
    name = "Gateway Auth Missing on Loopback"
    severity = Severity.CRITICAL
    description = "Loopback gateway with the Control UI on has no auth secret"
    remediation = "Set gateway.auth (token recommended) or turn off the Control UI"

    def evaluate(self, install: Install) -> CheckResult:
        if install.kind != "openclaw":
            return self.make_result(
                status="pass",
                description=f"Not part of the {install.kind.capitalize()} audit; applies to OpenClaw",
            )
        if _bind(install) != "loopback":
            return self.make_result(status="pass", description="Covered by exposed-gateway")

        gateway = _gateway(install)
        if _section(gateway, "controlUi").get("enabled") is False:
            return self.make_result(status="pass", description="Control UI is turned off")

        auth = inst.resolve_gateway_auth(install)
        tailscale_mode = _section(gateway, "tailscale").get("mode") or "off"
        mode = _explicit_auth_mode(install) or auth.mode
        allow_tailscale = _section(gateway, "auth").get("allowTailscale")
        if allow_tailscale is None:
            allow_tailscale = tailscale_mode == "serve" and mode not in (
                "password",
                "trusted-proxy",
            )

        if _has_gateway_auth(install, auth) or (allow_tailscale and tailscale_mode == "serve"):
            return self.make_result(status="pass", description="Gateway auth is set")

        return self.make_result(
            status="fail",
            description="Gateway is on loopback with the Control UI on and no auth secret",
            evidence=Evidence(
                file=_config_name(install),
                details="A reverse proxy in front of the Control UI would allow unauthenticated access",
            ),
        )


# fs.auth_profiles.*
class AuthProfilesPermissionsCheck(PermissionInstallCheck):
    id = "auth-profiles-permissions"
    name = "Auth Profiles Permissions"
    severity = Severity.CRITICAL
    description = "auth-profiles.json (API keys and OAuth tokens) can be read or changed by others"
    remediation = "Run: chmod 600 on auth-profiles.json"
    chmod_mode = "600"

    def chmod_target(self, install: Install, result: CheckResult) -> Path | None:
        return Path(result.evidence.file) if result.evidence and result.evidence.file else None

    def evaluate(self, install: Install) -> CheckResult:
        paths = inst.auth_profile_paths(install)
        if not paths:
            return self.make_result(status="skip", description="No auth-profiles.json found")

        readable = None
        for path in paths:
            bits = _mode_bits(path)
            if bits is None:
                continue
            evidence = Evidence(file=str(path), value=f"mode {_octal(bits)}")
            if bits & (stat.S_IWGRP | stat.S_IWOTH):
                return self.make_result(
                    status="fail",
                    description="Other users can change auth-profiles.json and inject credentials",
                    evidence=evidence,
                )
            if readable is None and bits & (stat.S_IRGRP | stat.S_IROTH):
                readable = evidence

        if readable is not None:
            return self.make_result(
                status="fail",
                severity=Severity.MEDIUM,
                description="Other users can read auth-profiles.json",
                evidence=readable,
            )
        return self.make_result(
            status="pass", description=f"{len(paths)} auth-profiles.json file(s) are private"
        )


def _config_name(install: Install) -> str | None:
    return install.config_path.name if install.config_path else None


OPENCLAW_CHECKS = [
    ExposedGatewayCheck(),
    LoopbackNoAuthCheck(),
    PublicFunnelCheck(),
    PlaintextCredentialsCheck(),
    ConfigPermissionsCheck(),
    StateDirPermissionsCheck(),
    CredentialsPermissionsCheck(),
    AuthProfilesPermissionsCheck(),
    NoTLSCheck(),
    WorldReadableMemoryCheck(),
    InsecureControlUiCheck(),
    WeakGatewayTokenCheck(),
    LogRedactionOffCheck(),
    ExposedLogsCheck(),
]

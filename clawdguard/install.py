"""Find and load a Clawdbot, Moltbot or OpenClaw installation.

Clawdbot (to Jan 27, 2026) kept state in ~/.clawdbot with clawdbot.json, Moltbot
briefly used ~/.moltbot (and ~/.moldbot), and OpenClaw uses ~/.openclaw with
openclaw.json. All three configs are JSON5. A directory holding only config.yaml
is treated as a ClawdGuard v0.1 style target ("legacy-yaml").
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

InstallKind = Literal["openclaw", "moltbot", "clawdbot", "legacy-yaml"]
SecretSource = Literal["config", "env", "secretref"] | None


@dataclass
class Install:
    kind: InstallKind
    state_dir: Path
    config_path: Path | None
    config: dict | None
    # <state_dir>/.env merged with the process environment (process env wins).
    env: dict[str, str] = field(default_factory=dict)
    # Set when the config file exists but could not be read or parsed.
    config_error: str | None = None


@dataclass
class GatewayAuth:
    mode: str  # "none" | "token" | "password" | "trusted-proxy"
    token: str | None = None
    password: str | None = None
    token_source: SecretSource = None
    password_source: SecretSource = None


def discover(path: str | None = None, environ: Mapping[str, str] | None = None) -> Install | None:
    """Return the install at `path`, or search the default locations when path is None."""
    raise NotImplementedError


def load_install(target: Path, environ: Mapping[str, str] | None = None) -> Install | None:
    """Load an install from a state directory or a config file path."""
    raise NotImplementedError


def searched_locations(environ: Mapping[str, str] | None = None) -> list[Path]:
    """The places discover() looks, in order. Used in the 'not found' message."""
    raise NotImplementedError


def resolve_gateway_auth(install: Install) -> GatewayAuth:
    """Resolve gateway auth the way the gateway itself does (see src/gateway/auth.ts)."""
    raise NotImplementedError


def workspace_dir(install: Install) -> Path:
    """The agent workspace (memory lives in <workspace>/memory)."""
    raise NotImplementedError


def log_paths(install: Install) -> list[Path]:
    """Log files that exist for this install."""
    raise NotImplementedError

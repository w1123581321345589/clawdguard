"""Find and load a Clawdbot, Moltbot or OpenClaw installation.

Clawdbot (to Jan 27, 2026) kept state in ~/.clawdbot with clawdbot.json, Moltbot
briefly used ~/.moltbot (and ~/.moldbot), and OpenClaw uses ~/.openclaw with
openclaw.json. All three configs are JSON5. A directory holding only config.yaml
is treated as a ClawdGuard v0.1 style target ("legacy-yaml").
"""

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import json5

from .utils import load_yaml_config

InstallKind = Literal["openclaw", "moltbot", "clawdbot", "legacy-yaml"]
SecretSource = Literal["config", "env", "secretref"] | None

# Config file names in the order we prefer them when a directory holds more than one.
CONFIG_FILENAMES: dict[str, InstallKind] = {
    "openclaw.json": "openclaw",
    "moltbot.json": "moltbot",
    "moldbot.json": "moltbot",
    "clawdbot.json": "clawdbot",
}

STATE_DIRNAMES: dict[str, InstallKind] = {
    ".openclaw": "openclaw",
    ".moltbot": "moltbot",
    ".moldbot": "moltbot",
    ".clawdbot": "clawdbot",
}

# Env prefixes the gateway reads for its token/password. OpenClaw today ignores the
# legacy CLAWDBOT_* names; the Moltbot-era builds still honored them.
AUTH_ENV_PREFIXES: dict[str, tuple[str, ...]] = {
    "openclaw": ("OPENCLAW_",),
    "moltbot": ("OPENCLAW_", "CLAWDBOT_"),
    "clawdbot": ("CLAWDBOT_",),
    "legacy-yaml": (),
}

# Default rolling log locations ("<prefix>-YYYY-MM-DD.log" plus a legacy single file).
DEFAULT_LOG_DIRS: dict[str, tuple[Path, str]] = {
    "openclaw": (Path("/tmp/openclaw"), "openclaw"),
    "moltbot": (Path("/tmp/clawdbot"), "clawdbot"),
    "clawdbot": (Path("/tmp/clawdbot"), "clawdbot"),
    "legacy-yaml": (Path("/tmp/clawdbot"), "clawdbot"),
}

AUTH_MODES = {"none", "token", "password", "trusted-proxy"}
ENV_REF = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$")
ENV_LINE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")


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
    environ = os.environ if environ is None else environ

    if path:
        return load_install(_expand(path, environ), environ)

    for candidate, default_kind in _candidates(environ):
        install = _load(candidate, environ, default_kind)
        if install is not None:
            return install
    return None


def load_install(target: Path, environ: Mapping[str, str] | None = None) -> Install | None:
    """Load an install from a state directory or a config file path."""
    return _load(Path(target), os.environ if environ is None else environ, None)


def searched_locations(environ: Mapping[str, str] | None = None) -> list[Path]:
    """The places discover() looks, in order. Used in the 'not found' message."""
    environ = os.environ if environ is None else environ
    return [path for path, _ in _candidates(environ)]


def resolve_gateway_auth(install: Install) -> GatewayAuth:
    """Resolve gateway auth the way the gateway itself does (see src/gateway/auth.ts)."""
    if install.kind == "legacy-yaml":
        return GatewayAuth(mode="none")

    auth = _section(_section(install.config or {}, "gateway"), "auth")
    prefixes = AUTH_ENV_PREFIXES[install.kind]

    token, token_source = _resolve_secret(auth.get("token"), "GATEWAY_TOKEN", prefixes, install)
    password, password_source = _resolve_secret(
        auth.get("password"), "GATEWAY_PASSWORD", prefixes, install
    )

    mode = auth.get("mode")
    if mode not in AUTH_MODES:
        if password_source:
            mode = "password"
        elif token_source:
            mode = "token"
        elif install.kind == "clawdbot":
            # Clawdbot releases through 2026.1.24 ran without auth when none was set.
            mode = "none"
        else:
            # From Jan 26, 2026 the gateway requires auth by default.
            mode = "token"

    return GatewayAuth(
        mode=mode,
        token=token,
        password=password,
        token_source=token_source,
        password_source=password_source,
    )


def workspace_dir(install: Install) -> Path:
    """The agent workspace (memory lives in <workspace>/memory)."""
    agents = _section(install.config or {}, "agents")
    configured = _section(agents, "defaults").get("workspace")
    if isinstance(configured, str) and configured.strip():
        return _expand(configured.strip(), install.env)

    if install.kind == "openclaw":
        override = install.env.get("OPENCLAW_WORKSPACE_DIR", "").strip()
        if override:
            return _expand(override, install.env)
        return install.state_dir / "workspace"

    return _home(install.env) / "clawd"


def log_paths(install: Install) -> list[Path]:
    """Log files that exist for this install."""
    found: list[Path] = []

    logging = _section(install.config or {}, "logging")
    configured = logging.get("file")
    if isinstance(configured, str) and configured.strip():
        found.append(_expand(configured.strip(), install.env))
    else:
        log_dir, prefix = DEFAULT_LOG_DIRS[install.kind]
        found.extend(sorted(log_dir.glob(f"{prefix}*.log")))

    # The macOS/systemd service writes gateway logs under the state dir.
    found.extend(sorted((install.state_dir / "logs").glob("*.log")))

    unique = []
    for path in found:
        if path.is_file() and path not in unique:
            unique.append(path)
    return unique


def _candidates(environ: Mapping[str, str]) -> list[tuple[Path, InstallKind]]:
    home = _home(environ)
    candidates: list[tuple[Path, InstallKind]] = []

    def from_env(name: str, kind: InstallKind) -> None:
        value = environ.get(name, "").strip()
        if value:
            candidates.append((_expand(value, environ), kind))

    from_env("OPENCLAW_CONFIG_PATH", "openclaw")
    from_env("OPENCLAW_STATE_DIR", "openclaw")
    candidates.append((home / ".openclaw", "openclaw"))
    from_env("CLAWDBOT_CONFIG_PATH", "clawdbot")
    from_env("CLAWDBOT_STATE_DIR", "clawdbot")
    candidates.append((home / ".clawdbot", "clawdbot"))
    candidates.append((home / ".moltbot", "moltbot"))
    candidates.append((home / ".moldbot", "moltbot"))
    return candidates


def _load(
    target: Path, environ: Mapping[str, str], default_kind: InstallKind | None
) -> Install | None:
    if target.is_file():
        return _from_config_file(target, environ, default_kind)
    if not target.is_dir():
        return None

    for filename in CONFIG_FILENAMES:
        config_file = target / filename
        if config_file.is_file():
            return _from_config_file(config_file, environ, default_kind)

    if (target / "config.yaml").is_file():
        return _legacy(target, environ)

    kind = STATE_DIRNAMES.get(target.name) or default_kind
    if kind is not None:
        # OpenClaw runs fine without a config file; defaults apply.
        return Install(
            kind=kind,
            state_dir=target,
            config_path=None,
            config={},
            env=_merged_env(target, environ),
        )

    # An unrecognized directory: keep v0.1 behavior, every config check will skip.
    return _legacy(target, environ)


def _from_config_file(
    config_file: Path, environ: Mapping[str, str], default_kind: InstallKind | None
) -> Install:
    state_dir = config_file.parent

    if config_file.suffix in (".yaml", ".yml"):
        return _legacy(state_dir, environ, config_file)

    kind = (
        CONFIG_FILENAMES.get(config_file.name)
        or STATE_DIRNAMES.get(state_dir.name)
        or default_kind
        or "openclaw"
    )
    config, error = _read_json5(config_file)
    return Install(
        kind=kind,
        state_dir=state_dir,
        config_path=config_file,
        config=config,
        env=_merged_env(state_dir, environ),
        config_error=error,
    )


def _legacy(
    state_dir: Path, environ: Mapping[str, str], config_file: Path | None = None
) -> Install:
    config_file = config_file or state_dir / "config.yaml"
    return Install(
        kind="legacy-yaml",
        state_dir=state_dir,
        config_path=config_file if config_file.is_file() else None,
        config=load_yaml_config(config_file),
        env=_merged_env(state_dir, environ),
    )


def _read_json5(path: Path) -> tuple[dict | None, str | None]:
    try:
        data = json5.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as e:
        return None, f"Could not read {path.name}: {e}"
    except ValueError as e:
        return None, f"Could not parse {path.name}: {e}"
    if not isinstance(data, dict):
        return None, f"{path.name} does not contain a JSON object"
    return data, None


def _merged_env(state_dir: Path, environ: Mapping[str, str]) -> dict[str, str]:
    env = _read_dotenv(state_dir / ".env")
    env.update(environ)
    return env


def _read_dotenv(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return values

    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = ENV_LINE.match(line)
        if not match:
            continue
        key, value = match.group(1), match.group(2).strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


def _resolve_secret(
    value: object, env_suffix: str, prefixes: tuple[str, ...], install: Install
) -> tuple[str | None, SecretSource]:
    if isinstance(value, dict):
        # A SecretRef ({source: "env" | "file" | "exec", ...}) is not plaintext.
        return None, "secretref"

    if isinstance(value, str) and value.strip():
        value = value.strip()
        ref = ENV_REF.match(value)
        if ref:
            resolved = install.env.get(ref.group(1), "").strip()
            # Unresolved here can still resolve in the gateway's own environment.
            return resolved or None, "env"
        return value, "config"

    for prefix in prefixes:
        resolved = install.env.get(prefix + env_suffix, "").strip()
        if resolved:
            return resolved, "env"
    return None, None


def _section(config: dict, key: str) -> dict:
    value = config.get(key)
    return value if isinstance(value, dict) else {}


def _home(environ: Mapping[str, str]) -> Path:
    home = environ.get("HOME", "").strip()
    return Path(home) if home else Path.home()


def _expand(value: str, environ: Mapping[str, str]) -> Path:
    if value == "~" or value.startswith(("~/", "~\\")):
        return _home(environ) / value[2:]
    return Path(value)

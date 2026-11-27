import os
from pathlib import Path

import pytest

from clawdguard.checks import openclaw
from clawdguard.checks.base import Severity
from clawdguard.install import GatewayAuth, Install

ANTHROPIC_KEY = "sk-ant-api03-" + "A" * 95
LONG_TOKEN = "f" * 48


def fake_resolve_gateway_auth(install: Install) -> GatewayAuth:
    # Follows src/gateway/auth.ts: explicit mode wins, else password, else token, else none.
    auth = ((install.config or {}).get("gateway") or {}).get("auth") or {}
    token = auth.get("token") or install.env.get("OPENCLAW_GATEWAY_TOKEN")
    password = auth.get("password") or install.env.get("OPENCLAW_GATEWAY_PASSWORD")
    if isinstance(token, dict):
        token_source, token = "secretref", None
        has_token = True
    else:
        token_source = "config" if auth.get("token") else ("env" if token else None)
        has_token = bool(token)
    mode = auth.get("mode") or ("password" if password else "token" if has_token else "none")
    return GatewayAuth(mode=mode, token=token, password=password, token_source=token_source)


@pytest.fixture(autouse=True)
def fake_install_helpers(monkeypatch):
    monkeypatch.setattr(openclaw.inst, "resolve_gateway_auth", fake_resolve_gateway_auth)
    monkeypatch.setattr(openclaw.inst, "workspace_dir", lambda i: i.state_dir / "workspace")
    monkeypatch.setattr(
        openclaw.inst, "log_paths", lambda i: sorted((i.state_dir / "logs").glob("*.log"))
    )


def make_install(tmp_path: Path, config: dict | None = None, text: str | None = None, **kw):
    state = tmp_path / ".openclaw"
    state.mkdir(mode=0o700, exist_ok=True)
    os.chmod(state, 0o700)
    config_path = state / "openclaw.json"
    config_path.write_text(text if text is not None else "{}")
    os.chmod(config_path, 0o600)
    return Install(
        kind="openclaw",
        state_dir=state,
        config_path=config_path,
        config=config if config is not None else {},
        env=kw.pop("env", {}),
        **kw,
    )


def result(check_id: str, install: Install):
    check = next(c for c in openclaw.OPENCLAW_CHECKS if c.id == check_id)
    return check.run(install)


def failing(install: Install) -> dict[str, Severity]:
    return {
        r.id: r.severity
        for r in (c.run(install) for c in openclaw.OPENCLAW_CHECKS)
        if r.status == "fail"
    }


def test_twelve_checks_critical_first():
    checks = openclaw.OPENCLAW_CHECKS
    assert len(checks) == 12
    assert len({c.id for c in checks}) == 12
    assert checks[0].severity == Severity.CRITICAL


def test_secure_default_install_passes_everything(tmp_path):
    install = make_install(tmp_path)
    assert failing(install) == {}


def test_secure_exposed_install_passes(tmp_path):
    config = {
        "gateway": {
            "bind": "lan",
            "auth": {"mode": "token", "token": LONG_TOKEN},
            "tls": {"enabled": True},
        }
    }
    assert failing(make_install(tmp_path, config)) == {}


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        ({"gateway": {"bind": "lan"}}, {"exposed-gateway": Severity.CRITICAL}),
        ({"gateway": {"bind": "auto"}}, {"exposed-gateway": Severity.CRITICAL}),
        ({"gateway": {"bind": "tailnet"}}, {"exposed-gateway": Severity.CRITICAL}),
        (
            {"gateway": {"bind": "custom", "customBindHost": "0.0.0.0"}},
            {"exposed-gateway": Severity.CRITICAL},
        ),
        ({"gateway": {"bind": "lan", "auth": {"mode": "none"}}}, {"exposed-gateway": "critical"}),
    ],
)
def test_exposed_gateway_without_auth(tmp_path, config, expected):
    config["gateway"]["tls"] = {"enabled": True}
    assert failing(make_install(tmp_path, config)) == expected


def test_exposed_gateway_with_env_token_is_not_flagged(tmp_path):
    config = {"gateway": {"bind": "lan", "tls": {"enabled": True}}}
    install = make_install(tmp_path, config, env={"OPENCLAW_GATEWAY_TOKEN": LONG_TOKEN})
    assert failing(install) == {}


def test_loopback_without_auth_is_fine(tmp_path):
    assert failing(make_install(tmp_path, {"gateway": {"bind": "loopback"}})) == {}


def test_tailscale_funnel(tmp_path):
    config = {"gateway": {"tailscale": {"mode": "funnel"}, "auth": {"password": "${PW}"}}}
    assert failing(make_install(tmp_path, config)) == {"public-funnel": Severity.CRITICAL}


def test_tailscale_serve_is_fine(tmp_path):
    assert failing(make_install(tmp_path, {"gateway": {"tailscale": {"mode": "serve"}}})) == {}


@pytest.mark.parametrize("flag", ["allowInsecureAuth", "dangerouslyDisableDeviceAuth"])
def test_insecure_control_ui(tmp_path, flag):
    config = {"gateway": {"controlUi": {flag: True}}}
    assert failing(make_install(tmp_path, config)) == {"insecure-control-ui": Severity.MEDIUM}


def test_short_token(tmp_path):
    config = {"gateway": {"auth": {"mode": "token", "token": "abc123"}}}
    install = make_install(tmp_path, config)
    assert failing(install) == {"weak-gateway-token": Severity.MEDIUM}
    assert "abc123" not in str(result("weak-gateway-token", install).model_dump())


def test_secretref_token_is_not_checked_for_length(tmp_path):
    config = {"gateway": {"auth": {"token": {"source": "env", "id": "GW_TOKEN"}}}}
    assert failing(make_install(tmp_path, config)) == {}


def test_api_key_in_config_is_critical(tmp_path):
    text = '{ models: { providers: { anthropic: { apiKey: "' + ANTHROPIC_KEY + '" } } } }'
    install = make_install(tmp_path, {"models": {}}, text=text)
    assert failing(install) == {"plaintext-credentials": Severity.CRITICAL}
    assert ANTHROPIC_KEY not in str(result("plaintext-credentials", install).model_dump())


def test_gateway_token_in_config_is_not_a_plaintext_finding(tmp_path):
    config = {"gateway": {"auth": {"token": LONG_TOKEN}}}
    text = '{ gateway: { auth: { token: "' + LONG_TOKEN + '" } } }'
    assert failing(make_install(tmp_path, config, text=text)) == {}


def test_env_reference_api_key_is_fine(tmp_path):
    text = '{ models: { providers: { anthropic: { apiKey: "${ANTHROPIC_API_KEY}" } } } }'
    assert failing(make_install(tmp_path, {}, text=text)) == {}


def test_gateway_password_in_config_is_medium(tmp_path):
    config = {"gateway": {"auth": {"password": "correct-horse-battery-staple"}}}
    assert failing(make_install(tmp_path, config)) == {"plaintext-credentials": Severity.MEDIUM}


def test_gateway_password_env_ref_is_fine(tmp_path):
    config = {"gateway": {"auth": {"password": "${OPENCLAW_GATEWAY_PASSWORD}"}}}
    assert failing(make_install(tmp_path, config)) == {}


def test_exposed_without_tls(tmp_path):
    config = {"gateway": {"bind": "lan", "auth": {"token": LONG_TOKEN}}}
    assert failing(make_install(tmp_path, config)) == {"no-tls": Severity.HIGH}


def test_exposed_behind_tailscale_serve_needs_no_tls(tmp_path):
    config = {
        "gateway": {"bind": "lan", "auth": {"token": LONG_TOKEN}, "tailscale": {"mode": "serve"}}
    }
    assert failing(make_install(tmp_path, config)) == {}


def test_log_redaction_off(tmp_path):
    config = {"logging": {"redactSensitive": "off"}}
    assert failing(make_install(tmp_path, config)) == {"log-redaction-off": Severity.MEDIUM}


@pytest.mark.parametrize(
    ("mode", "severity"),
    [
        (0o644, Severity.CRITICAL),
        (0o620, Severity.CRITICAL),
        (0o602, "critical"),
        (0o640, "medium"),
    ],
)
def test_config_permissions(tmp_path, mode, severity):
    install = make_install(tmp_path)
    os.chmod(install.config_path, mode)
    assert failing(install) == {"config-permissions": severity}


def test_config_symlink(tmp_path):
    install = make_install(tmp_path)
    real = tmp_path / "real.json"
    real.write_text("{}")
    os.chmod(real, 0o600)
    install.config_path.unlink()
    install.config_path.symlink_to(real)
    assert failing(install) == {"config-permissions": Severity.MEDIUM}


@pytest.mark.parametrize(
    ("mode", "severity"),
    [(0o777, Severity.CRITICAL), (0o770, Severity.MEDIUM), (0o755, Severity.MEDIUM)],
)
def test_state_dir_permissions(tmp_path, mode, severity):
    install = make_install(tmp_path)
    os.chmod(install.state_dir, mode)
    try:
        assert failing(install) == {"state-dir-permissions": severity}
    finally:
        os.chmod(install.state_dir, 0o700)


@pytest.mark.parametrize(("mode", "severity"), [(0o770, "critical"), (0o750, "medium")])
def test_credentials_permissions(tmp_path, mode, severity):
    install = make_install(tmp_path)
    creds = install.state_dir / "credentials"
    creds.mkdir()
    os.chmod(creds, mode)
    assert failing(install) == {"credentials-permissions": severity}


def test_readable_logs(tmp_path):
    install = make_install(tmp_path)
    logs = install.state_dir / "logs"
    logs.mkdir()
    (logs / "gateway.log").write_text("x")
    os.chmod(logs / "gateway.log", 0o644)
    assert failing(install) == {"exposed-logs": Severity.MEDIUM}


def test_readable_memory(tmp_path):
    install = make_install(tmp_path)
    memory = install.state_dir / "workspace" / "memory"
    memory.mkdir(parents=True)
    (memory / "notes.md").write_text("x")
    os.chmod(memory / "notes.md", 0o644)
    assert failing(install) == {"world-readable-memory": Severity.HIGH}


def test_private_files_pass(tmp_path):
    install = make_install(tmp_path)
    for sub in ("credentials", "logs", "workspace/memory"):
        (install.state_dir / sub).mkdir(parents=True)
    os.chmod(install.state_dir / "credentials", 0o700)
    for f in (install.state_dir / "logs" / "a.log", install.state_dir / "workspace/memory/m.md"):
        f.write_text("x")
        os.chmod(f, 0o600)
    assert failing(install) == {}


def test_config_error_skips_config_checks(tmp_path):
    install = make_install(tmp_path, text="{ broken", config_error="invalid JSON5 at line 1")
    install.config = None
    results = {c.id: c.run(install) for c in openclaw.OPENCLAW_CHECKS}
    assert results["exposed-gateway"].status == "skip"
    assert "invalid JSON5" in results["exposed-gateway"].description
    assert results["config-permissions"].status == "pass"


def test_missing_optional_paths_skip(tmp_path):
    install = make_install(tmp_path)
    results = {c.id: c.run(install).status for c in openclaw.OPENCLAW_CHECKS}
    assert results["credentials-permissions"] == "skip"
    assert results["exposed-logs"] == "skip"
    assert results["world-readable-memory"] == "skip"


def test_permission_checks_skip_on_windows(tmp_path, monkeypatch):
    install = make_install(tmp_path)
    os.chmod(install.config_path, 0o666)
    monkeypatch.setattr(openclaw.os, "name", "nt")
    assert result("config-permissions", install).status == "skip"

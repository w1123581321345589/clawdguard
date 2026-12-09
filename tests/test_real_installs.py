"""End-to-end scans of Clawdbot, Moltbot and OpenClaw layouts through the CLI."""

import json
import os

import pytest
from typer.testing import CliRunner

from clawdguard.cli import app
from clawdguard.web import create_app

runner = CliRunner()

SECURE_OPENCLAW = """{
  // Written by the onboarding wizard
  meta: { lastTouchedVersion: "2026.11.20" },
  gateway: {
    mode: "local",
    port: 18789,
    bind: "loopback",
    auth: { mode: "token", token: "3f9c1b7e8a2d4f6b9c0e1a3d5f7b9e2c" },
  },
}
"""

EXPOSED_CLAWDBOT = """{
  meta: { lastTouchedVersion: "2026.1.24-1" },
  gateway: {
    bind: "lan",
    tailscale: { mode: "funnel" },
    controlUi: { allowInsecureAuth: true },
  },
  models: { providers: { anthropic: { apiKey: "sk-ant-api03-%s" } } },
  logging: { redactSensitive: "off" },
}
""" % ("A" * 95)


def make_install(home, dirname, filename, body, mode=0o600):
    state = home / dirname
    state.mkdir(mode=0o700)
    config = state / filename
    config.write_text(body)
    os.chmod(config, mode)
    return state, config


def scan(home, *args, env=None):
    environ = {"HOME": str(home), **(env or {})}
    return runner.invoke(app, ["scan", "--json", *args], env=environ)


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    for var in (
        "OPENCLAW_CONFIG_PATH",
        "OPENCLAW_STATE_DIR",
        "CLAWDBOT_CONFIG_PATH",
        "CLAWDBOT_STATE_DIR",
        "OPENCLAW_GATEWAY_TOKEN",
        "CLAWDBOT_GATEWAY_TOKEN",
        "OPENCLAW_GATEWAY_PASSWORD",
        "CLAWDBOT_GATEWAY_PASSWORD",
    ):
        monkeypatch.delenv(var, raising=False)
    return home


def failed(report):
    return {f["id"]: f["severity"] for f in report["findings"]}


def test_finds_openclaw_without_a_path(home):
    make_install(home, ".openclaw", "openclaw.json", SECURE_OPENCLAW)
    result = scan(home)
    report = json.loads(result.output)
    assert report["install_kind"] == "openclaw"
    assert report["clawdbot_version"] == "2026.11.20"
    assert report["summary"]["overall_status"] == "PASS", failed(report)
    assert report["findings"] == []
    assert result.exit_code == 0


def test_exposed_clawdbot_install_from_january(home):
    make_install(home, ".clawdbot", "clawdbot.json", EXPOSED_CLAWDBOT, mode=0o644)
    result = scan(home)
    report = json.loads(result.output)
    assert report["install_kind"] == "clawdbot"
    found = failed(report)
    assert found["exposed-gateway"] == "critical"
    assert found["public-funnel"] == "critical"
    assert found["plaintext-credentials"] == "critical"
    assert found["config-permissions"] == "critical"
    assert found["insecure-control-ui"] == "medium"
    assert found["log-redaction-off"] == "medium"
    assert found["no-tls"] == "high"
    assert result.exit_code == 1
    assert "AAAAAAAAAA" not in result.output


def test_high_only_failure_is_not_called_critical(home):
    body = '{ gateway: { bind: "lan", auth: { mode: "token", token: "%s" } } }' % ("x" * 40)
    make_install(home, ".openclaw", "openclaw.json", body)
    result = runner.invoke(app, ["scan"], env={"HOME": str(home)})
    assert result.exit_code == 1
    assert "Overall: FAIL (high-severity issues found)" in result.output
    assert "critical issues" not in result.output


def test_moltbot_layout(home):
    make_install(home, ".moltbot", "moltbot.json", SECURE_OPENCLAW)
    report = json.loads(scan(home).output)
    assert report["install_kind"] == "moltbot"


def test_path_can_be_the_config_file(home):
    _, config = make_install(home, ".openclaw", "openclaw.json", SECURE_OPENCLAW)
    report = json.loads(scan(home, "--path", str(config)).output)
    assert report["install_kind"] == "openclaw"
    assert report["config_path"] == str(config)


def test_env_token_counts_as_auth(home):
    body = '{ gateway: { bind: "lan", tls: { enabled: true } } }'
    make_install(home, ".openclaw", "openclaw.json", body)
    report = json.loads(scan(home, env={"OPENCLAW_GATEWAY_TOKEN": "x" * 40}).output)
    assert "exposed-gateway" not in failed(report)


def test_nothing_installed_lists_where_it_looked(home):
    result = runner.invoke(app, ["scan"], env={"HOME": str(home)})
    assert result.exit_code == 2
    assert ".openclaw" in result.output
    assert ".clawdbot" in result.output


def test_malformed_config_does_not_crash(home):
    make_install(home, ".openclaw", "openclaw.json", "{ gateway: { bind: ")
    result = scan(home)
    report = json.loads(result.output)
    assert "Traceback" not in result.output
    assert report["summary"]["skipped"] > 0


def test_dashboard_reports_install_kind(home):
    make_install(home, ".openclaw", "openclaw.json", SECURE_OPENCLAW)
    client = create_app().test_client()
    data = client.get("/api/scan").get_json()
    assert data["install_kind"] == "openclaw"
    assert data["status"] == "PASS"


def test_unreadable_config_is_never_a_pass(home):
    make_install(
        home, ".openclaw", "openclaw.json", '{ gateway: { bind: "lan", auth: { mode: "none" '
    )
    result = scan(home)
    report = json.loads(result.output)
    assert report["summary"]["overall_status"] in ("INCOMPLETE", "FAIL")
    assert report["config_error"]
    assert result.exit_code != 0


def test_dashboard_rejects_rebinding_hosts(home):
    make_install(home, ".openclaw", "openclaw.json", SECURE_OPENCLAW)
    client = create_app().test_client()
    assert client.get("/api/scan", headers={"Host": "evil.example:8000"}).status_code == 403
    assert client.get("/api/scan", headers={"Host": "localhost:8000"}).status_code == 200
    assert client.get("/api/scan", headers={"Host": "127.0.0.1:8000"}).status_code == 200

import json
import os

import pytest
from typer.testing import CliRunner

from clawdguard.cli import app
from clawdguard.web import create_app

runner = CliRunner()

VULNERABLE_CONFIG = """
version: "2026.1.24"
gateway:
  host: 0.0.0.0
  port: 18789
tools:
  enabled: [shell, file_write, web_search]
"""

HARDENED_CONFIG = """
gateway:
  host: 127.0.0.1
  port: 24811
  auth: {enabled: true}
  tls: {enabled: true}
  rate_limit: {enabled: true}
tools:
  enabled: [web_search]
"""

LONG_KEY = "sk-ant-api03-" + "A" * 95


@pytest.fixture
def vulnerable(tmp_path):
    (tmp_path / "config.yaml").write_text(VULNERABLE_CONFIG)
    (tmp_path / "credentials.json").write_text(json.dumps({"anthropic_api_key": LONG_KEY}))
    os.chmod(tmp_path / "config.yaml", 0o644)
    os.chmod(tmp_path / "credentials.json", 0o644)
    return tmp_path


@pytest.fixture
def hardened(tmp_path):
    (tmp_path / "config.yaml").write_text(HARDENED_CONFIG)
    os.chmod(tmp_path / "config.yaml", 0o600)
    return tmp_path


def test_vulnerable_install_fails(vulnerable):
    result = runner.invoke(app, ["scan", "--path", str(vulnerable)])
    assert result.exit_code == 1
    assert "Exposed Gateway" in result.output
    assert "Plaintext Credentials" in result.output


def test_hardened_install_passes(hardened):
    result = runner.invoke(app, ["scan", "--path", str(hardened)])
    assert result.exit_code == 0
    assert "PASS" in result.output


def test_missing_path_is_an_error_not_a_pass(tmp_path):
    result = runner.invoke(app, ["scan", "--path", str(tmp_path / "does-not-exist")])
    assert result.exit_code == 2
    assert "PASS" not in result.output


def test_empty_directory_is_incomplete_not_pass(tmp_path):
    result = runner.invoke(app, ["scan", "--path", str(tmp_path)])
    assert result.exit_code == 2
    assert "INCOMPLETE" in result.output


def test_json_output_is_valid_json(vulnerable):
    result = runner.invoke(app, ["scan", "--path", str(vulnerable), "--json"])
    data = json.loads(result.output)
    assert data["summary"]["overall_status"] == "FAIL"
    assert all(f["status"] == "fail" for f in data["findings"])


def test_json_never_leaks_the_secret(vulnerable):
    result = runner.invoke(app, ["scan", "--path", str(vulnerable), "--json", "-v"])
    assert LONG_KEY not in result.output


def test_output_file(vulnerable, tmp_path):
    out = tmp_path / "report.json"
    runner.invoke(app, ["scan", "--path", str(vulnerable), "-o", str(out)])
    assert json.loads(out.read_text())["summary"]["critical"] >= 2


def test_skipped_checks_are_not_reported_as_findings(hardened):
    result = runner.invoke(app, ["scan", "--path", str(hardened), "--json"])
    data = json.loads(result.output)
    assert data["findings"] == []
    assert data["summary"]["skipped"] >= 1


def test_no_interactive_prompt(hardened):
    # Must run unattended (CI, scripts) without asking for input.
    result = runner.invoke(app, ["scan", "--path", str(hardened)], input="")
    assert "email" not in result.output.lower()
    assert result.exit_code == 0


def test_web_command_exists():
    result = runner.invoke(app, ["web", "--help"])
    assert result.exit_code == 0
    assert "127.0.0.1" in result.output


def test_dashboard_api(vulnerable):
    client = create_app().test_client()
    assert client.get("/").status_code == 200
    data = client.get("/api/scan", query_string={"path": str(vulnerable)}).get_json()
    assert data["status"] == "FAIL"
    assert data["counts"]["critical"] >= 2
    assert len(data["findings"]) == 10


def test_dashboard_missing_path_returns_404(tmp_path):
    client = create_app().test_client()
    resp = client.post("/api/scan", json={"path": str(tmp_path / "nope")})
    assert resp.status_code == 404


def test_dashboard_has_no_email_capture():
    client = create_app().test_client()
    html = client.get("/").get_data(as_text=True)
    assert "subscribe" not in html.lower()
    assert client.post("/api/subscribe", json={"email": "a@b.co"}).status_code in (404, 405)


def test_empty_config_sections_do_not_crash_checks(tmp_path):
    (tmp_path / "config.yaml").write_text("gateway:\nauth:\ntools:\n")
    result = runner.invoke(app, ["scan", "--path", str(tmp_path), "--json"])
    data = json.loads(result.output)
    assert "Check failed" not in result.output
    assert data["summary"]["skipped"] < 5

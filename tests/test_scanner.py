import json
import os
import tempfile
from pathlib import Path

import pytest

from clawdguard.checks.credentials import scan_for_credentials
from clawdguard.scanner import Scanner
from clawdguard.utils import check_file_permissions


class TestCredentialDetection:
    def test_detects_openai_key(self):
        content = 'api_key = "sk-1234567890abcdefghijklmnopqrstuvwxyz1234567890ab"'
        findings = scan_for_credentials(content)
        assert len(findings) > 0

    def test_detects_anthropic_key(self):
        content = "ANTHROPIC_API_KEY=sk-ant-api03-" + "a" * 90
        findings = scan_for_credentials(content)
        assert len(findings) > 0

    def test_detects_github_pat(self):
        content = "token: ghp_abcdefghijklmnopqrstuvwxyz1234567890"
        findings = scan_for_credentials(content)
        assert len(findings) > 0

    def test_detects_aws_key(self):
        content = 'aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"'
        findings = scan_for_credentials(content)
        assert len(findings) > 0

    def test_no_false_positives_on_clean_content(self):
        content = """
        name: my-project
        version: 1.0.0
        description: A sample project
        """
        findings = scan_for_credentials(content)
        assert len(findings) == 0


class TestScanner:
    def test_scanner_handles_missing_directory(self):
        scanner = Scanner(path="/nonexistent/path")
        report = scanner.run()
        assert report.summary.total_checks == 10
        assert report.summary.skipped >= 0

    def test_scanner_with_valid_config(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_content = """
gateway:
  host: 127.0.0.1
  port: 18789
auth:
  enabled: true
"""
            config_path = Path(tmpdir) / "config.yaml"
            config_path.write_text(config_content)

            scanner = Scanner(path=tmpdir)
            report = scanner.run()

            assert report.summary.total_checks == 10
            gateway_findings = [f for f in report.findings if f.id == "exposed-gateway"]
            assert len(gateway_findings) == 0 or gateway_findings[0].status == "pass"

    def test_scanner_detects_exposed_gateway(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_content = """
gateway:
  host: 0.0.0.0
  port: 18789
"""
            config_path = Path(tmpdir) / "config.yaml"
            config_path.write_text(config_content)

            scanner = Scanner(path=tmpdir)
            report = scanner.run()

            gateway_findings = [f for f in report.findings if f.id == "exposed-gateway"]
            assert len(gateway_findings) == 1
            assert gateway_findings[0].status == "fail"

    def test_scanner_json_output(self):
        scanner = Scanner()
        report = scanner.run()

        json_dict = report.to_dict()
        assert "scanner_version" in json_dict
        assert "summary" in json_dict
        assert "findings" in json_dict

        json_str = json.dumps(json_dict)
        parsed = json.loads(json_str)
        assert parsed["summary"]["total_checks"] == 10


class TestFilePermissions:
    def test_secure_permissions(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"test content")
            f.flush()
            os.chmod(f.name, 0o600)

            is_secure, perms = check_file_permissions(Path(f.name))
            assert is_secure
            assert perms == "600"

            os.unlink(f.name)

    def test_insecure_permissions(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"test content")
            f.flush()
            os.chmod(f.name, 0o644)

            is_secure, perms = check_file_permissions(Path(f.name))
            assert not is_secure
            assert perms == "644"

            os.unlink(f.name)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])


@pytest.mark.parametrize(
    "content",
    [
        '{"token": "9f8e7d6c5b4a3f2e1d0c"}',
        '{"api_key": "abcdefghijklmnopqrstuvwx"}',
        '{"password": "hunter2hunter2"}',
        '{"access_token": "9f8e7d6c5b4a3f2e1d0c"}',
    ],
)
def test_detects_secrets_in_json(content):
    assert scan_for_credentials(content)


@pytest.mark.parametrize(
    "content",
    [
        '{"tokenizer": "cl100k_base_long_name"}',
        '{"max_tokens": 4096}',
        '{"password": ""}',
    ],
)
def test_ignores_lookalike_keys(content):
    assert not scan_for_credentials(content)


def test_one_secret_matched_by_two_patterns_counts_once():
    findings = scan_for_credentials('{"anthropic_api_key": "sk-ant-api03-' + "A" * 95 + '"}')
    assert [name for name, _ in findings] == ["Anthropic API Key"]

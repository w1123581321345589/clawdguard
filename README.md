# ClawdGuard

A security scanner for Clawdbot installations. ClawdGuard scans your Clawdbot configuration for common security vulnerabilities and misconfigurations, helping you secure your AI agent setup before attackers can exploit it.

## Quick Start

```bash
# Install
pip install clawdguard

# Run a scan
clawdguard scan
```

## Features

ClawdGuard checks for 10 common security issues:

| Check | Severity | Description |
|-------|----------|-------------|
| Exposed Gateway | Critical | Gateway bound to 0.0.0.0 instead of 127.0.0.1 |
| No Authentication | Critical | Gateway has no authentication configured |
| Plaintext Credentials | Critical | API keys or tokens stored in plaintext |
| World-Readable Config | High | Config files readable by all users |
| World-Readable Memory | High | Memory/context files readable by all users |
| No TLS/SSL | High | Gateway not using TLS encryption |
| Permissive Tools | Medium | Dangerous tools enabled without restrictions |
| No Rate Limiting | Medium | No rate limiting configured on gateway |
| Exposed Logs | Medium | Log files may contain sensitive data |
| Default Port | Low | Using default port 18789 which is easily scannable |

## Usage

```bash
# Basic scan (uses ~/.clawdbot by default)
clawdguard scan

# Scan a specific directory
clawdguard scan --path /home/user/.clawdbot

# Output as JSON
clawdguard scan --json

# Save report to file
clawdguard scan --output report.json

# Only show critical and high severity issues
clawdguard scan --min-severity high

# Verbose mode with detailed evidence
clawdguard scan -v

# Show version
clawdguard --version
```

## Example Output

```
+-------------------------------------------------------------+
|                    ClawdGuard Scanner v0.1                   |
|              Security Scanner for Clawdbot                   |
+-------------------------------------------------------------+

Scanning: /home/user/.clawdbot

[CRITICAL] Exposed Gateway
  - Gateway bound to 0.0.0.0 - accessible from any network
  - Fix: Set gateway.host to '127.0.0.1' in config.yaml

[CRITICAL] Plaintext Credentials
  - Found 3 API keys in credentials.json
  - Fix: Use environment variables or a secrets manager

[HIGH] World-Readable Config
  - config.yaml has permissions 644 (should be 600)
  - Fix: Run chmod 600 ~/.clawdbot/config.yaml

--------------------------------------------------------------

Summary:
  Critical: 2
  High: 1
  Medium: 0
  Low: 0
  Passed: 7

Overall: FAIL - Critical issues found
```

## JSON Output

Use `--json` or `--output report.json` for machine-readable output:

```json
{
  "scanner_version": "0.1.0",
  "scan_timestamp": "2025-01-27T14:30:00Z",
  "target_path": "/home/user/.clawdbot",
  "summary": {
    "total_checks": 10,
    "critical": 2,
    "high": 1,
    "medium": 0,
    "low": 0,
    "passed": 7,
    "overall_status": "FAIL"
  },
  "findings": [...]
}
```

## Exit Codes

- `0` - Scan passed or only low/medium severity issues found
- `1` - Critical or high severity issues found

## Development

```bash
# Clone the repository
git clone https://github.com/w1123581321345589/clawdguard.git
cd clawdguard

# Install with dev dependencies
pip install -e ".[dev]"

# Run tests
pytest
```

## Web Interface

ClawdGuard also includes a web dashboard for browser-based scanning:

```bash
python -m clawdguard.web
```

Then open http://localhost:5000 in your browser.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

MIT License - see LICENSE file for details.

## Links

- [GitHub Repository](https://github.com/w1123581321345589/clawdguard)
- [Report Issues](https://github.com/w1123581321345589/clawdguard/issues)

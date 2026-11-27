# ClawdGuard

Security scanner for AI agent runtimes. Finds misconfigurations and vulnerabilities in your agent installation before attackers do.

## Why?

AI agents have full system access: shell commands, file system, API calls. That's powerful, but dangerous if misconfigured. Exposed instances with plaintext API keys, no authentication, and world-readable configs are everywhere.

ClawdGuard scans your installation in seconds and tells you what to fix.

## Quick Start

```bash
pip install clawdguard
clawdguard scan
```

Or scan a specific path:

```bash
clawdguard scan --path ~/.clawdbot
```

## What It Checks

| Check                 | Severity | Description                                        |
|-----------------------|----------|----------------------------------------------------|
| Exposed Gateway       | Critical | Gateway bound to 0.0.0.0 (accessible from network) |
| No Authentication     | Critical | Gateway has no auth configured                     |
| Plaintext Credentials | Critical | API keys/tokens in config files                    |
| World-Readable Config | High     | Config files readable by all users                 |
| World-Readable Memory | High     | Memory/context files exposed                       |
| No TLS/SSL            | High     | Gateway not using encryption                       |
| Permissive Tools      | Medium   | Dangerous tools enabled without restrictions       |
| No Rate Limiting      | Medium   | No rate limiting on gateway                        |
| Exposed Logs          | Medium   | Log files with sensitive data accessible           |
| Default Port          | Low      | Using easily-scannable default port                |

## Output

Terminal output with severity-colored findings and fix recommendations:

```
╭─────────────────────────────────────────────────────────────╮
│                    ClawdGuard Scanner v0.1                   │
╰─────────────────────────────────────────────────────────────╯

[CRITICAL] Exposed Gateway
  └─ Gateway bound to 0.0.0.0
  └─ Fix: Set gateway.host to '127.0.0.1' in config.yaml

[CRITICAL] Plaintext Credentials
  └─ Found 3 API keys in credentials.json
  └─ Fix: Use environment variables

Summary: 2 Critical, 1 High, 1 Medium, 0 Low
```

## JSON Export

```bash
clawdguard scan --json > report.json
```

## Web Dashboard

ClawdGuard includes a web dashboard for browser-based scanning:

```bash
clawdguard web
```

Then open http://localhost:8000

## Coming Soon

- Real-time activity monitoring
- Policy engine (block dangerous commands)
- Slack/email alerts
- Multi-agent support

## Contributing

Issues and PRs welcome. This is early software.

## License

MIT

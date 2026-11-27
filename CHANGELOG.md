# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [0.2.0] - Unreleased

### Added
- Scans real Clawdbot, Moltbot and OpenClaw installs: reads `clawdbot.json`, `moltbot.json`, `moldbot.json` and `openclaw.json` (JSON5).
- Finds the install automatically. Checks `$OPENCLAW_CONFIG_PATH`, `$OPENCLAW_STATE_DIR`, `~/.openclaw`, `$CLAWDBOT_CONFIG_PATH`, `$CLAWDBOT_STATE_DIR`, `~/.clawdbot`, `~/.moltbot` and `~/.moldbot`, in that order.
- `--path` accepts either a state directory or a config file.
- New checks for real installs, each tied to a check in the built-in security audit: exposed gateway, Tailscale Funnel, insecure Control UI auth, short gateway token, plaintext credentials, config, state directory and credentials permissions, readable logs, log redaction off, missing TLS, and readable agent memory.
- Gateway auth is resolved the way the gateway resolves it, including `*_GATEWAY_TOKEN` and `*_GATEWAY_PASSWORD` environment variables, `${VAR}` references and SecretRefs.
- Reports and the dashboard show the detected install type, config path and state directory.
- `loopback-no-auth` for current OpenClaw installs and `auth-profiles-permissions` for stored API keys.
- `MOLTBOT_CONFIG_PATH` and `MOLTBOT_STATE_DIR` are honored, and Moltbot-era logs are read from `/tmp/moltbot`.
- `${VAR}` references are resolved anywhere inside a value.

### Security
- The dashboard only answers requests addressed to localhost, which blocks DNS rebinding.
- A config that cannot be parsed is reported and never counts as a pass.

### Changed
- When nothing is found, the error lists every location that was searched.
- The ten original checks now run only for `config.yaml` targets. Their behavior is unchanged.

## [0.1.2] - 2026-11-27

### Added
- `python -m clawdguard` and a pipx install path.

### Fixed
- Detect token, password and api_key values in JSON files, not just YAML and .env.
- Count a secret once when two patterns match it, labeled by vendor.
- Config checks share one loader, so empty sections no longer crash them.

### Changed
- Narrowed broad exception handlers and removed dead code and unused arguments.
- README states exactly which files are read.

## [0.1.1] - 2026-11-27

### Security
- The dashboard binds to localhost with debug off. It previously bound to 0.0.0.0 with the Werkzeug debugger enabled.
- Escape all output rendered in the dashboard.

### Added
- The documented `clawdguard web` command.
- CLI and dashboard tests, with CI on Python 3.11 to 3.13 and on the lowest supported dependency versions.
- MIT LICENSE file.

### Fixed
- Missing or empty targets exit with code 2 instead of reporting PASS.
- `--json` writes valid JSON. Line wrapping previously corrupted it.
- Skipped checks no longer print as findings.

### Removed
- The email signup prompt and endpoint.
- Unused runtime dependencies (pytest, requests).

### Changed
- Raised the typer minimum to 0.16 for compatibility with Click 8.2 and later.
- README covers installing from GitHub, exit codes and the Clawdbot to OpenClaw rename.

## [0.1.0] - 2026-01-27

### Added
- Initial scanner for Clawdbot installations with ten checks: exposed gateway, missing authentication, plaintext credentials, world-readable config and memory, missing TLS, permissive tools, missing rate limiting, exposed logs and default port.
- Terminal report with severity colors and fix recommendations.
- JSON export and a web dashboard.

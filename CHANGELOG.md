# Changelog

## [0.2.1] - 2026-12-09

### Fixed
- A scan that failed on high findings alone still said "Critical issues found". The summary now names the worst severity it found.
- Permission fixes print the command by itself, `chmod 600 <path>`, instead of `Run: chmod 600 <path>`.

### Changed
- The help text and the dashboard name all three installs: Clawdbot, Moltbot and OpenClaw.
- The README notes that current OpenClaw has retired the settings behind `insecure-control-ui` and `log-redaction-off`.
- CI uses the current major versions of its GitHub Actions, which run on Node 24.

### Removed
- Code left in the dashboard from the 0.1 email signup.

## [0.2.0] - 2026-11-27

### Added
- Reads real Clawdbot, Moltbot and OpenClaw installs: `clawdbot.json`, `moltbot.json`, `moldbot.json` and `openclaw.json` (JSON5), plus the `.env` file next to them.
- Finds the install on its own from the `OPENCLAW_*`, `MOLTBOT_*` and `CLAWDBOT_*` path variables and the default state directories. The README lists the order.
- `--path` takes either a state directory or a config file.
- Fourteen checks for real installs. Twelve follow a rule in the platform's built-in security audit, and `no-tls` and `world-readable-memory` are ClawdGuard's own.
- Gateway auth resolves the way the gateway resolves it, including the `*_GATEWAY_TOKEN` and `*_GATEWAY_PASSWORD` variables, `${VAR}` references anywhere in a value, and SecretRefs.
- Moltbot-era logs are read from `/tmp/moltbot`.
- Reports and the dashboard show the install type, config path and state directory.

### Security
- The dashboard only answers requests addressed to localhost, which blocks DNS rebinding.
- A config that can't be parsed is reported and never counts as a pass.

### Changed
- When nothing is found, the error lists every place it looked.
- The ten 0.1 checks now run only on `config.yaml` targets. They behave the same as before.

## [0.1.2] - 2026-11-27

### Added
- `python -m clawdguard`, and a pipx install path in the README.

### Fixed
- Token, password and API key values are detected in JSON files as well as YAML and .env.
- A secret that matches two patterns is counted once and labeled by vendor.
- Config checks share one loader, so an empty section no longer crashes them.

### Changed
- Narrowed broad exception handlers and removed dead code and unused arguments.
- The README says exactly which files are read.

## [0.1.1] - 2026-11-27

### Security
- The dashboard binds to localhost with debug off. It used to bind to 0.0.0.0 with the Werkzeug debugger on.
- Everything the dashboard renders is escaped.

### Added
- The `clawdguard web` command the README already documented.
- CLI and dashboard tests, with CI on Python 3.11 to 3.13 and on the lowest supported dependency versions.
- The MIT LICENSE file.

### Fixed
- A missing or empty target exits with code 2 instead of reporting PASS.
- `--json` writes valid JSON. Line wrapping used to corrupt it.
- Skipped checks no longer print as findings.

### Removed
- The email signup prompt and endpoint.
- Unused runtime dependencies (pytest, requests).

### Changed
- Raised the typer minimum to 0.16 so it works with Click 8.2 and later.
- The README covers installing from GitHub, exit codes and the Clawdbot to OpenClaw rename.

## [0.1.0] - 2026-01-27

### Added
- First scanner for Clawdbot installs, with ten checks: exposed gateway, missing authentication, plaintext credentials, world-readable config and memory, missing TLS, permissive tools, missing rate limiting, exposed logs and default port.
- Terminal report with severity colors and fix recommendations.
- JSON export, a web dashboard and an email signup.

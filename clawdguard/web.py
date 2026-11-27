from flask import Flask, jsonify, render_template, request

from clawdguard.checks import SEVERITY_RANK
from clawdguard.scanner import Scanner

STATUS_RANK = {"fail": 0, "skip": 1, "pass": 2}


def scan_payload(scanner: Scanner) -> dict:
    report = scanner.run()
    results = sorted(
        scanner.results, key=lambda r: (STATUS_RANK[r.status], SEVERITY_RANK[r.severity])
    )
    checks = [
        {
            "title": r.name,
            "severity": r.severity.value,
            "description": r.description,
            "recommendation": r.remediation if r.status == "fail" else None,
            "passed": r.status == "pass",
            "skipped": r.status == "skip",
        }
        for r in results
    ]
    summary = report.summary
    return {
        "findings": checks,
        "counts": {
            "critical": summary.critical,
            "high": summary.high,
            "medium": summary.medium,
            "low": summary.low,
            "passed": summary.passed,
            "skipped": summary.skipped,
        },
        "target_path": report.target_path,
        "install_kind": report.install_kind,
        "config_path": report.config_path,
        "status": summary.overall_status,
    }


def create_app() -> Flask:
    app = Flask(__name__)

    def scan(path: str | None):
        scanner = Scanner(path=path or None)
        if not scanner.target_exists():
            message = scanner.not_found_message()
            message = message[0].upper() + message[1:]
            return jsonify({"status": "error", "message": message}), 404
        return jsonify(scan_payload(scanner))

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/scan", methods=["GET", "POST"])
    def api_scan():
        if request.method == "POST":
            return scan((request.get_json(silent=True) or {}).get("path"))
        return scan(request.args.get("path"))

    return app

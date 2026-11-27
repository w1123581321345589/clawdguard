from typing import Optional

from flask import Flask, render_template, jsonify, request

from clawdguard.scanner import Scanner


def run_scan(target_path: Optional[str] = None):
    scanner = Scanner(path=target_path)

    if not scanner.target_exists():
        return None, str(scanner.config_path)

    report = scanner.run()

    checks = []
    for result in scanner.results:
        checks.append({
            'title': result.name,
            'severity': result.severity.value,
            'description': result.description,
            'recommendation': result.remediation if result.status == 'fail' else None,
            'passed': result.status == 'pass',
            'skipped': result.status == 'skip',
        })

    status_rank = {'fail': 0, 'skip': 1, 'pass': 2}
    severity_rank = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
    checks.sort(key=lambda c: (
        status_rank['pass' if c['passed'] else 'skip' if c['skipped'] else 'fail'],
        severity_rank.get(c['severity'], 4),
    ))

    return {
        'findings': checks,
        'counts': {
            'critical': report.summary.critical,
            'high': report.summary.high,
            'medium': report.summary.medium,
            'low': report.summary.low,
            'passed': report.summary.passed,
            'skipped': report.summary.skipped,
        },
        'target_path': report.target_path,
        'status': report.summary.overall_status,
    }, None


def create_app() -> Flask:
    app = Flask(__name__, template_folder='templates', static_folder='static')

    def scan_response(target_path: Optional[str]):
        results, missing = run_scan(target_path)
        if results is None:
            return jsonify({
                'status': 'error',
                'message': f'No Clawdbot installation found at {missing}',
            }), 404
        return jsonify(results)

    @app.route('/')
    def index():
        return render_template('index.html')

    @app.route('/api/scan', methods=['POST'])
    def api_scan():
        data = request.get_json(silent=True) or {}
        return scan_response(data.get('path') or None)

    @app.route('/api/scan', methods=['GET'])
    def api_scan_get():
        return scan_response(request.args.get('path') or None)

    return app


if __name__ == '__main__':
    create_app().run(host='127.0.0.1', port=8000, debug=False)

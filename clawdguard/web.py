from flask import Flask, render_template, jsonify, request
from pathlib import Path
from typing import Optional
from clawdguard.scanner import Scanner

app = Flask(__name__, template_folder='templates', static_folder='static')

def run_scan(target_path: Optional[str] = None):
    scanner = Scanner(path=target_path)
    report = scanner.run()
    
    findings = []
    for finding in report.findings:
        findings.append({
            'title': finding.name,
            'severity': finding.severity,
            'description': finding.description,
            'recommendation': finding.remediation,
            'passed': finding.status == 'pass',
            'skipped': finding.status == 'skip'
        })
    
    for check in scanner.checks:
        check_result = None
        for f in report.findings:
            if f.id == check.id:
                check_result = f
                break
        
        if check_result is None:
            findings.append({
                'title': check.name,
                'severity': check.severity.value,
                'description': 'Security check passed',
                'recommendation': None,
                'passed': True,
                'skipped': False
            })
    
    return {
        'findings': findings,
        'counts': {
            'critical': report.summary.critical,
            'high': report.summary.high,
            'medium': report.summary.medium,
            'low': report.summary.low,
            'passed': report.summary.passed,
            'skipped': report.summary.skipped
        },
        'target_path': report.target_path,
        'status': report.summary.overall_status
    }

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan', methods=['POST'])
def api_scan():
    data = request.get_json() or {}
    target_path = data.get('path') or None
    results = run_scan(target_path)
    return jsonify(results)

@app.route('/api/scan', methods=['GET'])
def api_scan_get():
    target_path = request.args.get('path') or None
    results = run_scan(target_path)
    return jsonify(results)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)

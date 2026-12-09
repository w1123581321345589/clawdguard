import json
from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel

from .models import Finding, ScanReport

SEVERITY_STYLES = {
    "critical": "[bold red]CRITICAL[/bold red]",
    "high": "[orange1]HIGH[/orange1]",
    "medium": "[yellow]MEDIUM[/yellow]",
    "low": "[blue]LOW[/blue]",
}


def print_header(console: Console, version: str):
    header = Panel(
        f"[bold cyan]ClawdGuard Scanner v{version}[/bold cyan]\n[dim]Security scanner for Clawdbot, Moltbot and OpenClaw[/dim]",
        box=box.ROUNDED,
        padding=(0, 2),
    )
    console.print(header)
    console.print()


def print_finding(console: Console, finding: Finding, verbose: bool = False):
    severity_label = SEVERITY_STYLES.get(finding.severity, f"[dim]{finding.severity.upper()}[/dim]")

    console.print(f"{severity_label} {finding.name}")
    console.print(f"  [dim]└─[/dim] {finding.description}")

    if finding.evidence and verbose:
        if finding.evidence.file:
            console.print(f"  [dim]└─[/dim] [dim]File: {finding.evidence.file}[/dim]")
        if finding.evidence.details:
            console.print(f"  [dim]└─[/dim] [dim]{finding.evidence.details}[/dim]")

    if finding.remediation:
        console.print(f"  [dim]└─[/dim] [green]Fix: {finding.remediation}[/green]")

    console.print()


def print_summary(console: Console, report: ScanReport):
    console.print("[dim]" + "─" * 60 + "[/dim]")
    console.print()

    console.print("[bold]Summary:[/bold]")

    summary = report.summary
    console.print(f"  [red]Critical:[/red] {summary.critical}")
    console.print(f"  [orange1]High:[/orange1] {summary.high}")
    console.print(f"  [yellow]Medium:[/yellow] {summary.medium}")
    console.print(f"  [blue]Low:[/blue] {summary.low}")
    console.print(f"  [green]Passed:[/green] {summary.passed}")
    if summary.skipped > 0:
        console.print(f"  [dim]Skipped:[/dim] {summary.skipped}")
    console.print()

    if summary.overall_status == "PASS":
        console.print("[bold green]Overall: PASS (no issues found)[/bold green]")
    elif summary.overall_status == "WARN":
        console.print("[bold yellow]Overall: WARN (medium or low issues only)[/bold yellow]")
    elif summary.overall_status == "INCOMPLETE":
        reason = "the config could not be read" if report.config_error else "no config was found"
        console.print(
            f"[bold yellow]Overall: INCOMPLETE ({reason}, so the checks could not run)[/bold yellow]"
        )
    else:
        worst = "critical" if summary.critical else "high-severity"
        console.print(f"[bold red]Overall: FAIL ({worst} issues found)[/bold red]")

    console.print()
    console.print("[dim]Run 'clawdguard scan --help' for more options[/dim]")
    console.print("[dim]Report issues: https://github.com/w1123581321345589/clawdguard[/dim]")


def print_report(report: ScanReport, verbose: bool = False):
    console = Console()

    print_header(console, report.scanner_version)

    console.print(f"Scanning: [cyan]{report.target_path}[/cyan]")
    if report.install_kind and report.install_kind != "legacy-yaml":
        detail = report.install_kind.capitalize().replace("Openclaw", "OpenClaw")
        if report.clawdbot_version:
            detail += f" {report.clawdbot_version}"
        if report.config_path:
            detail += f", config {report.config_path}"
        console.print(f"Install: [cyan]{detail}[/cyan]")
    if report.config_error:
        console.print(f"[bold yellow]Config could not be read: {report.config_error}[/bold yellow]")
    console.print()

    if not report.findings:
        if report.summary.overall_status == "PASS":
            console.print("[green]No security issues found.[/green]")
        console.print()
    else:
        for finding in report.findings:
            print_finding(console, finding, verbose)

    print_summary(console, report)


def output_json(report: ScanReport, output_file: str | None = None) -> str:
    json_str = json.dumps(report.to_dict(), indent=2)

    if output_file:
        Path(output_file).write_text(json_str)

    return json_str

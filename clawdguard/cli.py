import typer
from typing import Optional
from rich.console import Console

from . import __version__
from .scanner import Scanner
from .output import print_report, output_json

app = typer.Typer(
    name="clawdguard",
    help="Security scanner for Clawdbot installations",
    add_completion=False,
)

console = Console()


def version_callback(value: bool):
    if value:
        console.print(f"ClawdGuard Scanner v{__version__}")
        raise typer.Exit()


@app.command()
def scan(
    path: Optional[str] = typer.Option(
        None,
        "--path",
        "-p",
        help="Path to Clawdbot config directory (default: ~/.clawdbot)",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output results as JSON",
    ),
    output: Optional[str] = typer.Option(
        None,
        "--output",
        "-o",
        help="Save report to file (implies --json)",
    ),
    min_severity: Optional[str] = typer.Option(
        None,
        "--min-severity",
        "-s",
        help="Minimum severity to report (critical, high, medium, low)",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Show detailed output with evidence",
    ),
):
    """
    Scan a Clawdbot installation for security vulnerabilities.
    
    Examples:
    
        clawdguard scan
        
        clawdguard scan --path /home/user/.clawdbot
        
        clawdguard scan --json
        
        clawdguard scan --output report.json
        
        clawdguard scan --min-severity high
        
        clawdguard scan -v
    """
    if min_severity and min_severity.lower() not in ["critical", "high", "medium", "low"]:
        console.print("[red]Error: min-severity must be one of: critical, high, medium, low[/red]")
        raise typer.Exit(1)
    
    scanner = Scanner(
        path=path,
        min_severity=min_severity,
        verbose=verbose,
    )
    
    report = scanner.run()
    
    if output or json_output:
        json_str = output_json(report, output)
        if not output:
            console.print(json_str)
        else:
            console.print(f"[green]Report saved to {output}[/green]")
    else:
        print_report(report, verbose)
    
    if report.summary.overall_status == "FAIL":
        raise typer.Exit(1)
    elif report.summary.overall_status == "WARN":
        raise typer.Exit(0)


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=version_callback,
        is_eager=True,
        help="Show version and exit",
    ),
):
    """
    ClawdGuard - Security scanner for Clawdbot installations.
    """
    pass


if __name__ == "__main__":
    app()

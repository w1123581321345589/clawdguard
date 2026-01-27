import typer
from typing import Optional
from rich.console import Console
from rich.prompt import Prompt

from . import __version__
from .scanner import Scanner
from .output import print_report, output_json
from .subscribers import is_valid_email, save_email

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


def prompt_for_email(scan_summary: dict = None):
    console.print()
    console.print("[dim]" + "─" * 60 + "[/dim]")
    console.print()
    console.print("[bold cyan]📬 Get security updates for Clawdbot[/bold cyan]")
    console.print()
    console.print("[dim]We'll notify you when we add new checks or find critical vulnerabilities.[/dim]")
    console.print()
    
    while True:
        email = Prompt.ask("[bold]Enter your email[/bold]")
        
        if email and is_valid_email(email):
            new_sub = save_email(email, source="cli", scan_summary=scan_summary)
            console.print()
            if new_sub:
                console.print("[green]✓ Thanks! We'll keep you posted.[/green]")
            else:
                console.print("[green]✓ You're already subscribed![/green]")
            break
        else:
            console.print("[yellow]Please enter a valid email address.[/yellow]")
    
    console.print()
    console.print("[dim]" + "─" * 60 + "[/dim]")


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
    no_prompt: bool = typer.Option(
        False,
        "--no-prompt",
        help="Skip email signup prompt (for CI/scripts)",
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
    
    if not json_output and not output and not no_prompt:
        scan_summary = {
            "critical": report.summary.critical,
            "high": report.summary.high,
            "medium": report.summary.medium,
            "low": report.summary.low,
            "passed": report.summary.passed,
            "status": report.summary.overall_status,
        }
        prompt_for_email(scan_summary)
    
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

import typer
from rich.console import Console

from . import __version__
from .output import output_json, print_report
from .scanner import Scanner

app = typer.Typer(
    name="clawdguard",
    help="Security scanner for Clawdbot, Moltbot and OpenClaw installs",
    add_completion=False,
)

console = Console()
err_console = Console(stderr=True)

EXIT_CODES = {"PASS": 0, "WARN": 0, "FAIL": 1, "INCOMPLETE": 2}


def version_callback(value: bool):
    if value:
        console.print(f"ClawdGuard Scanner v{__version__}")
        raise typer.Exit()


@app.command()
def scan(
    path: str | None = typer.Option(
        None,
        "--path",
        "-p",
        help="State directory or config file to scan (default: find it automatically)",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output results as JSON",
    ),
    output: str | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Save report to file (implies --json)",
    ),
    min_severity: str | None = typer.Option(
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
    Scan a Clawdbot, Moltbot or OpenClaw install for security problems.

    Exit codes: 0 = pass or warnings only, 1 = critical or high findings,
    2 = target not found or nothing could be checked.
    """
    if min_severity and min_severity.lower() not in ["critical", "high", "medium", "low"]:
        err_console.print(
            "[red]Error: min-severity must be one of: critical, high, medium, low[/red]"
        )
        raise typer.Exit(2)

    scanner = Scanner(path=path, min_severity=min_severity)

    if not scanner.target_exists():
        err_console.print(
            f"[red]Error: {scanner.not_found_message()}[/red]\n"
            "Use --path to point at a state directory or config file."
        )
        raise typer.Exit(2)

    report = scanner.run()

    if output or json_output:
        json_str = output_json(report, output)
        if output:
            err_console.print(f"[green]Report saved to {output}[/green]")
        else:
            # Plain stdout: Rich would wrap long lines and corrupt the JSON.
            typer.echo(json_str)
    else:
        print_report(report, verbose)

    raise typer.Exit(EXIT_CODES.get(report.summary.overall_status, 1))


@app.command()
def web(
    host: str = typer.Option(
        "127.0.0.1",
        "--host",
        help="Interface to bind. Defaults to localhost only.",
    ),
    port: int = typer.Option(8000, "--port", help="Port to listen on"),
):
    """
    Launch the local web dashboard.
    """
    from .web import create_app

    if host not in ("127.0.0.1", "localhost", "::1"):
        err_console.print(
            f"[yellow]Warning: binding to {host} exposes your scan results to the network.[/yellow]"
        )

    console.print(f"ClawdGuard dashboard running at http://{host}:{port}")
    create_app(bind_host=host).run(host=host, port=port, debug=False)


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
    Security scanner for Clawdbot, Moltbot and OpenClaw installs.
    """


if __name__ == "__main__":
    app()

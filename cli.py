"""
ReconX - Command Line Interface
"""
import asyncio
import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich.panel import Panel
from rich.text import Text

from core.config import ScanConfig
from core.scanner import ReconXScanner
from core.scheduler import ExportManager
from core.logger import get_logger

console = Console()
logger = get_logger("cli")

BANNER = """
[bold cyan]
██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██╗  ██╗
██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║╚██╗██╔╝
██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║ ╚███╔╝ 
██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║ ██╔██╗ 
██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██╔╝ ██╗
╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝
[/bold cyan]
[dim]Attack Surface Management & Reconnaissance Platform[/dim]
[dim cyan]v1.0.0 | Python 3.12 | Async Architecture[/dim cyan]
"""


@click.group()
def cli():
    """ReconX - Attack Surface Management & Reconnaissance Platform"""
    pass


@cli.command()
@click.argument("target")
@click.option("--threads", "-t", default=50, show_default=True, help="Concurrent threads")
@click.option("--timeout", default=10, show_default=True, help="Request timeout in seconds")
@click.option("--no-ports", is_flag=True, help="Skip port scanning")
@click.option("--no-screenshots", is_flag=True, default=True, help="Skip screenshots")
@click.option("--screenshots", is_flag=True, help="Enable screenshots (requires Playwright)")
@click.option("--sources", default="crtsh,alienvault,rapiddns,urlscan,anubis,threatcrowd",
              show_default=True, help="Comma-separated enumeration sources")
@click.option("--output", "-o", default=None, help="Output file (without extension)")
@click.option("--format", "fmt", type=click.Choice(["json", "csv", "html", "all"]),
              default="all", show_default=True, help="Export format")
@click.option("--verbose", "-v", is_flag=True, help="Verbose output")
def scan(target, threads, timeout, no_ports, no_screenshots, screenshots, sources, output, fmt, verbose):
    """Run a full reconnaissance scan against TARGET domain."""
    console.print(BANNER)
    console.print(Panel(
        f"[bold]Target:[/bold] [cyan]{target}[/cyan]\n"
        f"[bold]Threads:[/bold] {threads} | [bold]Timeout:[/bold] {timeout}s\n"
        f"[bold]Sources:[/bold] {sources}",
        title="[bold cyan]Scan Configuration[/bold cyan]",
        border_style="cyan"
    ))

    config = ScanConfig(
        target=target,
        threads=threads,
        timeout=timeout,
        scan_ports=not no_ports,
        take_screenshots=screenshots,
        sources=sources.split(","),
    )

    progress_task = None

    with Progress(
        SpinnerColumn(style="cyan"),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(bar_width=40, style="cyan", complete_style="green"),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Initializing...", total=100)

        def on_progress(task_name: str, pct: int):
            progress.update(task, completed=pct, description=task_name)

        scanner = ReconXScanner(config=config, on_progress=on_progress)
        session = asyncio.run(scanner.run())

    # Print summary
    stats = session.stats
    console.print()
    console.print(Panel(
        f"[bold green]✓ Scan Complete![/bold green]\n\n"
        f"[bold]Total Subdomains:[/bold] [cyan]{stats.get('total_subdomains', 0)}[/cyan]\n"
        f"[bold]Live Hosts:[/bold]       [green]{stats.get('live_hosts', 0)}[/green]\n"
        f"[bold]Open Ports:[/bold]       [yellow]{stats.get('open_ports', 0)}[/yellow]\n"
        f"[bold]SSL Issues:[/bold]       [red]{stats.get('ssl_issues', 0)}[/red]\n"
        f"[bold]Technologies:[/bold]     {stats.get('tech_count', 0)}\n"
        f"[bold]Takeover Vulns:[/bold]   [red]{stats.get('takeover_vulnerable', 0)}[/red]\n"
        f"[bold]Avg Security Score:[/bold] {stats.get('avg_security_score', 0)}/100",
        title="[bold]Results Summary[/bold]",
        border_style="green"
    ))

    # Print live hosts table
    live = [r for r in session.subdomains.values() if r.is_live]
    if live:
        table = Table(title="Live Hosts", border_style="cyan", header_style="bold cyan")
        table.add_column("Subdomain", style="cyan", no_wrap=True)
        table.add_column("Status", justify="center")
        table.add_column("Title")
        table.add_column("Server")
        table.add_column("Technologies")
        table.add_column("CDN/WAF")
        table.add_column("Open Ports")
        
        table.add_column("Score", justify="center")

        for r in sorted(live, key=lambda x: x.subdomain):
            status = str(r.http_status or r.https_status or "?")
            status_color = "green" if (r.http_status or 0) < 400 else "red"
            score_color = "green" if r.security_score >= 70 else "yellow" if r.security_score >= 40 else "red"
            cdn_waf = r.cdn or ""
            if r.waf:
                cdn_waf += f" / {r.waf}"
            table.add_row(
                r.subdomain,
                f"[{status_color}]{status}[/{status_color}]",
                (r.title or "")[:40],
                r.server or "",
                ", ".join(r.technologies[:2]),
                cdn_waf,
                ", ".join(map(str, r.open_ports)) if r.open_ports else "-",
                f"[{score_color}]{r.security_score}[/{score_color}]",
            )
        console.print(table)

    # Print vulnerabilities
    vulns = [r for r in session.subdomains.values() if r.takeover_vulnerable]
    if vulns:
        console.print()
        vtable = Table(title="⚠ Takeover Vulnerabilities", border_style="red", header_style="bold red")
        vtable.add_column("Subdomain")
        vtable.add_column("Service")
        vtable.add_column("IPs")
        for r in vulns:
            vtable.add_row(r.subdomain, r.takeover_service or "", ", ".join(r.ip_addresses))
        console.print(vtable)

    # Export
    em = ExportManager(session)
    if fmt in ("json", "all"):
        path = em.export_json()
        console.print(f"[dim]JSON → {path}[/dim]")
    if fmt in ("csv", "all"):
        path = em.export_csv()
        console.print(f"[dim]CSV  → {path}[/dim]")
    if fmt in ("html", "all"):
        path = em.export_html()
        console.print(f"[dim]HTML → {path}[/dim]")


@cli.command()
def gui():
    """Launch the ReconX graphical interface."""
    console.print(BANNER)
    console.print("[cyan]Launching GUI...[/cyan]")
    from gui.app import launch_gui
    launch_gui()


@cli.command()
@click.argument("report_file", type=click.Path(exists=True))
def view(report_file):
    """View an existing JSON report in the terminal."""
    data = json.loads(Path(report_file).read_text())
    console.print(Panel(
        f"[bold]Target:[/bold] {data.get('target')}\n"
        f"[bold]Scan ID:[/bold] {data.get('scan_id')}\n"
        f"[bold]Status:[/bold] {data.get('status')}\n"
        f"[bold]Started:[/bold] {data.get('started_at')}\n"
        f"[bold]Completed:[/bold] {data.get('completed_at')}",
        title="Scan Info"
    ))
    stats = data.get("stats", {})
    console.print(f"Subdomains: {stats.get('total_subdomains')} | Live: {stats.get('live_hosts')}")


if __name__ == "__main__":
    cli()

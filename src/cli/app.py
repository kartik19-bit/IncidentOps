"""
src/cli/app.py

Main CLI entrypoint for the Autonomous Multi-MCP Repository Auditor.
Accepts ANY public GitHub repository URL or local folder, orchestrates the audit across
multiple MCP servers, and presents a polished terminal report.
"""

import sys
import argparse
import asyncio
from pathlib import Path
from typing import Optional
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.markdown import Markdown

from src.agent.graph import repo_auditor_agent
from src.agent.workspace import set_active_workspace, get_active_workspace
from src.router.cost_tracker import cost_tracker

console = Console()


def render_banner():
    banner = """
[bold cyan]╔═══════════════════════════════════════════════════════════════════════╗
║               AUTONOMOUS MULTI-MCP REPOSITORY AUDITOR                 ║
║   Security MCP • PyPI Registry MCP • AST Quality MCP • LangGraph      ║
╚═══════════════════════════════════════════════════════════════════════╝[/bold cyan]
"""
    console.print(banner)


async def run_cli(target_repo_or_url: Optional[str] = None):
    render_banner()

    target = target_repo_or_url or "https://github.com/psf/requests"

    console.print(f"[bold yellow]🎯 Target Repository :[/bold yellow] [bold cyan]{target}[/bold cyan]")
    console.print("[dim]Cloning / Initializing dynamic workspace & starting Multi-MCP audit...[/dim]\n")

    # 1. Dynamically clone or point to repository
    try:
        workspace = set_active_workspace(target)
        console.print(f"[bold green]✔ Workspace ready at:[/bold green] [dim]{workspace}[/dim]\n")
    except Exception as e:
        console.print(f"[bold red]Failed to initialize repository target: {e}[/bold red]")
        return

    initial_state = {
        "repo_target": target,
        "max_iterations": 8,
    }

    with console.status("[bold green]Querying Multi-MCP servers: scanning dependencies, CVE advisories, and AST patterns...", spinner="dots"):
        final_state = await repo_auditor_agent.ainvoke(initial_state)

    console.print("\n[bold green]✔ Autonomous Multi-MCP Audit Complete![/bold green]\n")

    # 1. Render Multi-MCP Findings Summary
    mcp_findings = final_state.get("mcp_findings", [])
    if mcp_findings:
        m_table = Table(title="🌐 Multi-MCP Server Consultation Trajectory", border_style="cyan")
        m_table.add_column("MCP Server / Tool", style="bold magenta", width=30)
        m_table.add_column("Query Target", style="cyan", width=25)
        m_table.add_column("Server Finding", style="dim")

        for f in mcp_findings:
            args_summary = str(list(f.get("args", {}).values())[0]) if f.get("args") else "-"
            m_table.add_row(f.get("tool", ""), args_summary[:24], f.get("result", "")[:60] + "...")

        console.print(m_table)

    # 2. Render Comprehensive Markdown Audit Report
    report = final_state.get("audit_report_markdown", "")
    if report:
        console.print("\n[bold cyan]📋 Executive Audit & Improvement Report:[/bold cyan]")
        console.print(Panel(Markdown(report), border_style="cyan", padding=(1, 2)))

    # 3. Financial & Token Consumption Telemetry
    cost_summary = cost_tracker.get_summary()
    c_table = Table(border_style="green", show_header=True)
    c_table.add_column("Metric", style="bold green")
    c_table.add_column("Value", style="bold white")
    c_table.add_row("Total LLM Invocations", str(cost_summary.total_calls))
    c_table.add_row("Total Tokens Consumed", f"{cost_summary.total_tokens:,}")
    c_table.add_row("Actual Expenditure (USD)", f"${cost_summary.actual_cost_usd:.4f}")
    c_table.add_row("Router Savings vs Frontier", f"{cost_summary.savings_percent}%")
    console.print(Panel(c_table, title="💰 Semantic Router Resource Telemetry", border_style="green"))


def main():
    parser = argparse.ArgumentParser(description="Autonomous Multi-MCP Repository Auditor")
    parser.add_argument("repo", nargs="?", default="https://github.com/psf/requests", help="Any public GitHub URL or local directory path")
    args = parser.parse_args()
    asyncio.run(run_cli(args.repo))


if __name__ == "__main__":
    main()

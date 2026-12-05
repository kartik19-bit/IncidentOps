"""
src/cli/ui.py

Pure presentation components for the IncidentOps interactive terminal UX.
Contains Rich-based visual formatters: banners, tables, panels, and markdown reports.
"""

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.markdown import Markdown
from rich.text import Text

from src.router.cost_tracker import cost_tracker

console = Console()


def render_banner():
    """Renders the IncidentOps ASCII welcome banner."""
    title = Text("🚨 IncidentOps AI: Autonomous SRE Triage", style="bold red")
    subtitle = Text("Model Context Protocol (MCP) • LangGraph • Semantic LLM Router", style="dim cyan")
    console.print(Panel(Text.assemble(title, "\n", subtitle), border_style="red", expand=False))


def render_evidence_table(evidence_list: list):
    """Renders gathered diagnostic telemetry in a structured Rich table."""
    table = Table(title="🔍 Diagnostic Evidence Gathered", border_style="blue", show_header=True)
    table.add_column("Source / Step", style="bold cyan", width=22)
    table.add_column("Diagnostic Findings & Telemetry", style="white")

    for item in evidence_list:
        source_type = item.get("type", "telemetry")
        if source_type == "error_logs":
            findings = "\n".join([f"• {log.get('message', '')[:90]}" for log in item.get("findings", [])])
            table.add_row("Service Logs", findings)
        elif source_type == "slow_queries":
            findings = "\n".join([
                f"• {q.get('endpoint')} took {q.get('duration_ms')}ms: {q.get('query', '')[:60]}"
                for q in item.get("findings", [])
            ])
            table.add_row("Slow Query Telemetry", findings)
        elif source_type == "empirical_query_test":
            findings = f"Live Executed: {item.get('sql')}\nLatency: {item.get('duration_ms')}ms | Rows: {item.get('row_count')}"
            table.add_row("Empirical DB Test", findings)
        elif source_type == "system_metrics":
            m = item.get("findings", {})
            findings = f"CPU: {m.get('cpu_percent')}% | Memory: {m.get('memory_percent')}% (Avail: {m.get('memory_available_mb')}MB) | Disk: {m.get('disk_percent')}%"
            table.add_row("System / Host Metrics", findings)
        elif source_type == "recent_deployments":
            findings = "\n".join([
                f"• [{d.get('commit_hash')}] {d.get('relative_time')}: {d.get('message', '')[:65]}"
                for d in item.get("findings", [])
            ])
            table.add_row("Git Deploy History", findings)
        elif source_type == "network_probe":
            p = item.get("findings", {})
            status = p.get('status_code') or 'UNREACHABLE'
            findings = f"Target: {p.get('url')} | Status: {status} | Latency: {p.get('latency_ms')}ms"
            table.add_row("Network Health Probe", findings)
        elif source_type == "historical_runbooks":
            runbooks = item.get("findings", [])
            lines = []
            for rb in runbooks:
                meta = rb.get("metadata", {})
                dist = rb.get("distance", 0.0)
                sim = max(0.0, (1.0 - dist)) * 100
                lines.append(f"• [{rb.get('id')}] (Match: {sim:.1f}%) {meta.get('title')}\n  Fix: {meta.get('remediation', '')[:70]}...")
            table.add_row("Vector Memory (RAG)", "\n".join(lines))

    console.print(table)


def render_triage_decision(final_state: dict):
    """Renders the final incident triage decision panel."""
    outcome_text = Text()
    outcome_text.append(f"Confidence Score : {final_state.get('confidence_score', 0.0) * 100:.1f}%\n", style="bold cyan")
    outcome_text.append(f"Root Cause       : {final_state.get('root_cause')}\n", style="bold red")
    outcome_text.append(f"Remediation Fix  : {final_state.get('remediation_plan')}", style="bold green")

    console.print(Panel(outcome_text, title="🎯 Triage Decision", border_style="yellow"))


def render_postmortem(markdown_text: str):
    """Renders the structured post-mortem in a Rich markdown panel."""
    if markdown_text:
        console.print("\n[bold cyan]📄 Generated Incident Post-Mortem:[/bold cyan]\n")
        console.print(Panel(Markdown(markdown_text), border_style="cyan"))


def render_cost_summary():
    """Renders a financial and token consumption panel."""
    summary = cost_tracker.get_summary()

    table = Table(border_style="green", show_header=True)
    table.add_column("Metric", style="bold green")
    table.add_column("Value", style="bold white")

    table.add_row("Total LLM Invocations", str(summary.total_calls))
    table.add_row("Total Tokens Consumed", f"{summary.total_tokens:,}")
    table.add_row("Actual Expenditure (USD)", f"${summary.actual_cost_usd:.4f}")
    table.add_row("Counterfactual Frontier Cost", f"${summary.baseline_cost_usd:.4f}")
    table.add_row("Financial Savings", f"{summary.savings_percent}% (${summary.savings_usd:.4f})")

    console.print(Panel(table, title="💰 Semantic Router Cost & Efficiency", border_style="green"))

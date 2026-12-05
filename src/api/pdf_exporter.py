"""
src/api/pdf_exporter.py

High-Quality PDF Security & Architecture Audit Report Generator.
Converts the Multi-MCP audit report, telemetry, and security findings into a professional PDF.
Uses ReportLab with custom styling, tables, and branding.
"""

import io
from datetime import datetime, timezone
from typing import Dict, Any, List
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable


def generate_audit_pdf(
    repo_target: str,
    audit_id: int,
    report_markdown: str,
    cost_telemetry: Dict[str, Any],
    mcp_findings: List[Dict[str, Any]],
    created_at: str = ""
) -> bytes:
    """
    Generates a stylized PDF document in-memory and returns raw bytes.
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=20,
        leading=24,
        textColor=colors.HexColor('#0f172a'),
        spaceAfter=6
    )

    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        leading=14,
        textColor=colors.HexColor('#475569'),
        spaceAfter=15
    )

    h2_style = ParagraphStyle(
        'SectionH2',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=13,
        leading=16,
        textColor=colors.HexColor('#1e293b'),
        spaceBefore=14,
        spaceAfter=6
    )

    body_style = ParagraphStyle(
        'BodyDark',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=13,
        textColor=colors.HexColor('#334155'),
        spaceAfter=6
    )

    code_style = ParagraphStyle(
        'CodeSnippet',
        parent=styles['Normal'],
        fontName='Courier',
        fontSize=8,
        leading=10,
        textColor=colors.HexColor('#0f172a'),
        backColor=colors.HexColor('#f1f5f9'),
        spaceAfter=6
    )

    elements = []

    # Title & Header
    elements.append(Paragraph("Multi-MCP Autonomous Repository Audit Report", title_style))
    date_str = created_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    elements.append(Paragraph(f"Target Repository: <b>{repo_target}</b> | Audit ID: #{audit_id} | Date: {date_str}", subtitle_style))
    elements.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor('#6366f1'), spaceAfter=12))

    # Executive Summary Metrics Table
    summary_data = [
        [
            Paragraph("<b>Target Repository</b>", body_style),
            Paragraph(repo_target, body_style),
            Paragraph("<b>Total MCP Calls</b>", body_style),
            Paragraph(str(cost_telemetry.get("total_calls", 0)), body_style)
        ],
        [
            Paragraph("<b>Reasoning Tokens</b>", body_style),
            Paragraph(f"{cost_telemetry.get('total_tokens', 0):,}", body_style),
            Paragraph("<b>Audit Cost (USD)</b>", body_style),
            Paragraph(f"${cost_telemetry.get('actual_cost_usd', 0.0):.4f}", body_style)
        ]
    ]

    t = Table(summary_data, colWidths=[120, 150, 110, 130])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8fafc')),
        ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#e2e8f0')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('PADDING', (0, 0), (-1, -1), 6),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
    ]))
    elements.append(t)
    elements.append(Spacer(1, 14))

    # Clean markdown report lines
    elements.append(Paragraph("Detailed Audit Assessment & Remediation", h2_style))
    for line in report_markdown.split("\n"):
        line_s = line.strip()
        if not line_s:
            continue
        if line_s.startswith("# "):
            elements.append(Paragraph(f"<b>{line_s[2:]}</b>", h2_style))
        elif line_s.startswith("## "):
            elements.append(Paragraph(f"<b>{line_s[3:]}</b>", h2_style))
        elif line_s.startswith("### "):
            elements.append(Paragraph(f"<b>{line_s[4:]}</b>", body_style))
        elif line_s.startswith("- ") or line_s.startswith("* "):
            elements.append(Paragraph(f"&bull; {line_s[2:]}", body_style))
        elif line_s.startswith("```"):
            pass
        else:
            elements.append(Paragraph(line_s, body_style))

    elements.append(Spacer(1, 14))
    elements.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#e2e8f0'), spaceAfter=10))

    # Top MCP Consultations Table
    elements.append(Paragraph("Multi-MCP Consultation Trajectory (Sample)", h2_style))
    mcp_rows = [["Server / Tool", "Query Target", "Result Finding"]]
    for f in mcp_findings[:8]:
        mcp_rows.append([
            f.get("tool", ""),
            str(f.get("args", {}))[:35],
            str(f.get("result", ""))[:65] + "..."
        ])

    mcp_table = Table(mcp_rows, colWidths=[120, 130, 260])
    mcp_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e2e8f0')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor('#0f172a')),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 8),
        ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#cbd5e1')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
        ('PADDING', (0, 0), (-1, -1), 4),
    ]))
    elements.append(mcp_table)

    doc.build(elements)
    buffer.seek(0)
    return buffer.getvalue()

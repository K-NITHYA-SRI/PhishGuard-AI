
import os
from io import BytesIO
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import (
    getSampleStyleSheet,
    ParagraphStyle
)
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    HRFlowable,
    KeepTogether
)


NAVY = colors.HexColor("#172554")
BLUE = colors.HexColor("#2563EB")
LIGHT_BLUE = colors.HexColor("#EFF6FF")
DARK = colors.HexColor("#1E293B")
GREY = colors.HexColor("#64748B")
LIGHT_GREY = colors.HexColor("#F1F5F9")
RED = colors.HexColor("#DC2626")
ORANGE = colors.HexColor("#EA580C")
GREEN = colors.HexColor("#16A34A")


def safe_text(value):
    """Escape text before placing it inside a PDF paragraph."""

    if value is None:
        return "Not available"

    text = str(value)

    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def get_report_text(report):

    if isinstance(report, str):
        return report

    if isinstance(report, list):

        parts = []

        for item in report:

            if isinstance(item, dict):
                parts.append(item.get("text", str(item)))
            else:
                parts.append(str(item))

        return "\n".join(parts)

    return str(report) if report is not None else "No report available."


def get_risk_color(level):

    level = str(level).lower()

    if level == "high":
        return RED

    if level == "medium":
        return ORANGE

    if level == "low":
        return GREEN

    return GREY


def create_pdf_report(result, case_id=None):

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title="PhishGuard AI Investigation Report",
        author="PhishGuard AI"
    )

    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="BrandTitle",
            parent=styles["Title"],
            fontSize=24,
            leading=29,
            textColor=NAVY,
            alignment=TA_CENTER,
            spaceAfter=5
        )
    )

    styles.add(
        ParagraphStyle(
            name="SubtitleCustom",
            parent=styles["Normal"],
            fontSize=9,
            textColor=GREY,
            alignment=TA_CENTER,
            spaceAfter=14
        )
    )

    styles.add(
        ParagraphStyle(
            name="SectionCustom",
            parent=styles["Heading2"],
            fontSize=13,
            leading=17,
            textColor=NAVY,
            spaceBefore=13,
            spaceAfter=7
        )
    )

    styles.add(
        ParagraphStyle(
            name="BodyCustom",
            parent=styles["BodyText"],
            fontSize=9,
            leading=14,
            textColor=DARK,
            spaceAfter=5,
            wordWrap="CJK"
        )
    )

    styles.add(
        ParagraphStyle(
            name="SmallCustom",
            parent=styles["BodyText"],
            fontSize=8,
            leading=11,
            textColor=GREY
        )
    )

    styles.add(
        ParagraphStyle(
            name="WhiteHeader",
            parent=styles["Normal"],
            fontSize=10,
            textColor=colors.white,
            alignment=TA_CENTER
        )
    )

    story = []

    # ======================================
    # EXTRACT INVESTIGATION DATA
    # ======================================

    email = result.get("email_result") or {}
    urls = result.get("url_results") or []
    threat = result.get("threat_results") or []
    risk = result.get("risk_result") or {}

    sender = email.get(
        "sender_email",
        email.get("sender", "Unknown")
    )

    subject = email.get("subject", "No subject")

    score = risk.get(
        "score",
        risk.get("risk_score", 0)
    )

    level = risk.get(
        "level",
        risk.get("risk_level", "Unknown")
    )

    evidence = risk.get("evidence", [])

    try:
        score = float(score)
    except (TypeError, ValueError):
        score = 0

    risk_color = get_risk_color(level)

    report = get_report_text(result.get("report"))

    report_time = datetime.now().strftime(
        "%d %B %Y, %I:%M:%S %p"
    )

    # ======================================
    # HEADER
    # ======================================

    story.append(
        Paragraph("PHISHGUARD AI", styles["BrandTitle"])
    )

    story.append(
        Paragraph(
            "AI-POWERED PHISHING INVESTIGATION REPORT",
            styles["SubtitleCustom"]
        )
    )

    story.append(
        HRFlowable(
            width="100%",
            thickness=2,
            color=BLUE,
            spaceAfter=12
        )
    )

    metadata = [
        [
            Paragraph(
                f"<b>Case ID:</b> {safe_text(case_id or 'Not assigned')}",
                styles["BodyCustom"]
            ),
            Paragraph(
                f"<b>Generated:</b> {safe_text(report_time)}",
                styles["BodyCustom"]
            )
        ]
    ]

    metadata_table = Table(
        metadata,
        colWidths=[75 * mm, 95 * mm]
    )

    metadata_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), LIGHT_BLUE),
            ("BOX", (0, 0), (-1, -1), 0.5, BLUE),
            ("LEFTPADDING", (0, 0), (-1, -1), 9),
            ("RIGHTPADDING", (0, 0), (-1, -1), 9),
            ("TOPPADDING", (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE")
        ])
    )

    story.append(metadata_table)
    story.append(Spacer(1, 12))

    # ======================================
    # RISK SUMMARY
    # ======================================

    story.append(
        Paragraph("1. Risk Assessment", styles["SectionCustom"])
    )

    risk_table = Table(
        [
            [
                Paragraph(
                    "<b>RISK SCORE</b>",
                    styles["WhiteHeader"]
                ),
                Paragraph(
                    "<b>CLASSIFICATION</b>",
                    styles["WhiteHeader"]
                ),
                Paragraph(
                    "<b>URLS FOUND</b>",
                    styles["WhiteHeader"]
                )
            ],
            [
                Paragraph(
                    f"<b>{score:.0f}/100</b>",
                    styles["BrandTitle"]
                ),
                Paragraph(
                    f"<b>{safe_text(level).upper()}</b>",
                    styles["BrandTitle"]
                ),
                Paragraph(
                    f"<b>{len(urls)}</b>",
                    styles["BrandTitle"]
                )
            ]
        ],
        colWidths=[56 * mm, 56 * mm, 58 * mm]
    )

    risk_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("BACKGROUND", (0, 1), (-1, 1), LIGHT_BLUE),
            ("TEXTCOLOR", (1, 1), (1, 1), risk_color),
            ("BOX", (0, 0), (-1, -1), 0.7, BLUE),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.white),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 10),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 10)
        ])
    )

    story.append(risk_table)

    story.append(
        Paragraph(
            "The risk score is a heuristic evidence-based assessment, "
            "not a statistical probability of malicious activity.",
            styles["SmallCustom"]
        )
    )

    # ======================================
    # EMAIL DETAILS
    # ======================================

    story.append(
        Paragraph("2. Email Information", styles["SectionCustom"])
    )

    email_data = [
        [
            Paragraph("<b>Sender</b>", styles["BodyCustom"]),
            Paragraph(safe_text(sender), styles["BodyCustom"])
        ],
        [
            Paragraph("<b>Subject</b>", styles["BodyCustom"]),
            Paragraph(safe_text(subject), styles["BodyCustom"])
        ]
    ]

    email_table = Table(
        email_data,
        colWidths=[38 * mm, 132 * mm]
    )

    email_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), LIGHT_GREY),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7)
        ])
    )

    story.append(email_table)

    # ======================================
    # URL ANALYSIS
    # ======================================

    story.append(
        Paragraph("3. URL Analysis", styles["SectionCustom"])
    )

    if urls:

        for index, item in enumerate(urls, start=1):

            if not isinstance(item, dict):
                item = {"details": str(item)}

            story.append(
                Paragraph(
                    f"<b>URL {index}</b>",
                    styles["BodyCustom"]
                )
            )

            for key, value in item.items():

                story.append(
                    Paragraph(
                        f"<b>{safe_text(key)}:</b> "
                        f"{safe_text(value)}",
                        styles["BodyCustom"]
                    )
                )

            story.append(Spacer(1, 5))

    else:

        story.append(
            Paragraph(
                "No URLs were extracted from the email.",
                styles["BodyCustom"]
            )
        )

    # ======================================
    # THREAT INTELLIGENCE
    # ======================================

    story.append(
        Paragraph(
            "4. Threat Intelligence Findings",
            styles["SectionCustom"]
        )
    )

    if threat:

        for index, item in enumerate(threat, start=1):

            story.append(
                Paragraph(
                    f"<b>Result {index}</b>",
                    styles["BodyCustom"]
                )
            )

            if isinstance(item, dict):

                for key, value in item.items():

                    story.append(
                        Paragraph(
                            f"<b>{safe_text(key)}:</b> "
                            f"{safe_text(value)}",
                            styles["BodyCustom"]
                        )
                    )

            else:

                story.append(
                    Paragraph(
                        safe_text(item),
                        styles["BodyCustom"]
                    )
                )

    else:

        story.append(
            Paragraph(
                "No threat intelligence results were available "
                "for this investigation.",
                styles["BodyCustom"]
            )
        )

    # ======================================
    # RISK EVIDENCE
    # ======================================

    story.append(
        Paragraph(
            "5. Evidence-Based Risk Findings",
            styles["SectionCustom"]
        )
    )

    if evidence:

        for item in evidence:

            if isinstance(item, dict):

                finding = item.get(
                    "finding",
                    item.get("description", str(item))
                )

                points = item.get("points", "N/A")

                source = item.get("source", "Not specified")

                story.append(
                    Paragraph(
                        f"• <b>{safe_text(finding)}</b><br/>"
                        f"Source: {safe_text(source)} | "
                        f"Risk points: {safe_text(points)}",
                        styles["BodyCustom"]
                    )
                )

            else:

                story.append(
                    Paragraph(
                        f"• {safe_text(item)}",
                        styles["BodyCustom"]
                    )
                )

    else:

        story.append(
            Paragraph(
                "No separate risk evidence was recorded.",
                styles["BodyCustom"]
            )
        )

    # ======================================
    # GEMINI AI REPORT
    # ======================================

    story.append(
        Paragraph(
            "6. AI-Generated Investigation Report",
            styles["SectionCustom"]
        )
    )

    for line in report.splitlines():

        line = line.strip()

        if not line:
            story.append(Spacer(1, 4))
            continue

        if line.startswith("#"):

            heading = line.lstrip("#").strip()

            story.append(
                Paragraph(
                    safe_text(heading),
                    styles["Heading3"]
                )
            )

        else:

            story.append(
                Paragraph(
                    safe_text(line),
                    styles["BodyCustom"]
                )
            )

    # ======================================
    # DISCLAIMER
    # ======================================

    story.append(Spacer(1, 12))

    story.append(
        HRFlowable(
            width="100%",
            thickness=1,
            color=colors.HexColor("#CBD5E1"),
            spaceAfter=8
        )
    )

    story.append(
        Paragraph(
            "<b>Security Disclaimer</b>",
            styles["BodyCustom"]
        )
    )

    story.append(
        Paragraph(
            "This report is generated by PhishGuard AI using "
            "automated heuristic analysis, available threat "
            "intelligence and an AI-generated interpretation of "
            "the collected evidence. Findings may be incomplete. "
            "An unavailable threat intelligence result does not "
            "mean a URL is safe. This report should support, "
            "not replace, human security investigation.",
            styles["SmallCustom"]
        )
    )

    story.append(Spacer(1, 12))

    story.append(
        Paragraph(
            "Generated by PhishGuard AI | "
            "Cybersecurity Investigation Assistant",
            styles["SmallCustom"]
        )
    )

    # ======================================
    # PAGE FOOTER
    # ======================================

    def add_footer(canvas, doc):

        canvas.saveState()

        canvas.setStrokeColor(
            colors.HexColor("#CBD5E1")
        )

        canvas.line(
            18 * mm,
            13 * mm,
            A4[0] - 18 * mm,
            13 * mm
        )

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(GREY)

        canvas.drawString(
            18 * mm,
            8 * mm,
            "PhishGuard AI | Confidential Investigation Report"
        )

        canvas.drawRightString(
            A4[0] - 18 * mm,
            8 * mm,
            f"Page {doc.page}"
        )

        canvas.restoreState()

    document.build(
        story,
        onFirstPage=add_footer,
        onLaterPages=add_footer
    )

    buffer.seek(0)

    return buffer.getvalue()

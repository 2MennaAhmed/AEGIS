import io
import json
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether
)

BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR / "reports"


def safe_text(value):
    if value is None:
        return "Not available"

    return escape(str(value))


def make_paragraph(value, style):
    return Paragraph(safe_text(value), style)


def load_report_data():
    files = {
        "discovery": REPORTS_DIR / "discovery_results.json",
        "audit": REPORTS_DIR / "security_findings.json",
        "disclosure": REPORTS_DIR / "disclosure_findings.json"
    }

    result = {}

    for key, path in files.items():
        if not path.exists():
            result[key] = [] if key == "discovery" else {}
            continue

        with open(path, "r", encoding="utf-8") as file:
            result[key] = json.load(file)

    return result


def build_pdf(details, remediation=None, output_path=None):
    """
    Build a PDF from an assessment details dictionary.

    Returns PDF bytes when output_path is None.
    Otherwise writes the PDF to output_path and returns its bytes.
    """

    remediation = remediation or {}

    buffer = io.BytesIO()

    destination = output_path if output_path else buffer

    document = SimpleDocTemplate(
        destination,
        pagesize=A4,
        rightMargin=17 * mm,
        leftMargin=17 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title="AEGIS Security Assessment Report",
        author="AEGIS"
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="AEGISCover",
        parent=styles["Title"],
        fontSize=25,
        leading=31,
        alignment=TA_CENTER,
        textColor=colors.HexColor("#286da9"),
        spaceAfter=12
    ))

    styles.add(ParagraphStyle(
        name="AEGISSection",
        parent=styles["Heading2"],
        fontSize=14,
        leading=18,
        textColor=colors.HexColor("#286da9"),
        spaceBefore=12,
        spaceAfter=8
    ))

    styles.add(ParagraphStyle(
        name="AEGISBody",
        parent=styles["BodyText"],
        fontSize=8.5,
        leading=12,
        spaceAfter=4
    ))

    styles.add(ParagraphStyle(
        name="AEGISSmall",
        parent=styles["BodyText"],
        fontSize=7,
        leading=9
    ))

    styles.add(ParagraphStyle(
        name="AEGISCell",
        parent=styles["BodyText"],
        fontSize=7.5,
        leading=10
    ))

    story = []

    audit = details.get("audit", {})
    discovery = details.get("discovery", [])
    disclosure = details.get("disclosure", {})

    if isinstance(details.get("details"), dict):
        nested = details["details"]
        audit = nested.get("audit", audit)
        discovery = nested.get("discovery", discovery)
        disclosure = nested.get("disclosure", disclosure)

    target = audit.get("target", "Not available")
    scan_date = audit.get("scan_date", "Not available")
    score = audit.get("security_score", "N/A")
    findings = audit.get("findings", [])
    disclosures = disclosure.get("findings", [])

    story.append(Spacer(1, 25 * mm))
    story.append(Paragraph("AEGIS", styles["AEGISCover"]))
    story.append(Paragraph(
        "Automated Security Assessment Report",
        styles["Heading2"]
    ))
    story.append(Spacer(1, 12 * mm))

    cover_data = [
        ["Assessment Target", safe_text(target)],
        ["Assessment Date", safe_text(scan_date)],
        ["Discovered Services", str(len(discovery))],
        ["Security Findings", str(len(findings))],
        ["Information Disclosures", str(len(disclosures))],
        ["Experimental Score", f"{safe_text(score)} / 100"]
    ]

    cover_table = Table(cover_data, colWidths=[55 * mm, 105 * mm])

    cover_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e8f3fc")),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#286da9")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#dce8f3")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 8)
    ]))

    story.append(cover_table)
    story.append(Spacer(1, 12 * mm))

    story.append(Paragraph(
        "Important: The AEGIS score is an experimental heuristic. "
        "It is not a security certification and does not prove that "
        "the assessed system is secure.",
        styles["AEGISBody"]
    ))

    story.append(PageBreak())

    story.append(Paragraph("1. Executive Summary", styles["AEGISSection"]))

    severity = audit.get("severity_summary", {})

    severity_data = [
        ["Severity", "Count"],
        ["HIGH", str(severity.get("HIGH", 0))],
        ["MEDIUM", str(severity.get("MEDIUM", 0))],
        ["LOW", str(severity.get("LOW", 0))],
        ["INFO", str(severity.get("INFO", 0))]
    ]

    severity_table = Table(severity_data, colWidths=[65 * mm, 35 * mm])

    severity_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#286da9")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#dce8f3")),
        ("PADDING", (0, 0), (-1, -1), 7)
    ]))

    story.append(severity_table)

    story.append(Paragraph(
        "2. Discovered Services",
        styles["AEGISSection"]
    ))

    service_rows = [[
        "Host", "Port", "Protocol", "Service", "State", "Version"
    ]]

    for item in discovery:
        service_rows.append([
            safe_text(item.get("host")),
            safe_text(item.get("port")),
            safe_text(item.get("protocol")),
            safe_text(item.get("service")),
            safe_text(item.get("state")),
            safe_text(item.get("version"))
        ])

    service_table = Table(
        service_rows,
        colWidths=[28 * mm, 14 * mm, 19 * mm, 27 * mm, 20 * mm, 48 * mm],
        repeatRows=1
    )

    service_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#286da9")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#dce8f3")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("PADDING", (0, 0), (-1, -1), 5)
    ]))

    story.append(service_table)

    story.append(Paragraph(
        "3. Security Findings",
        styles["AEGISSection"]
    ))

    if not findings:
        story.append(Paragraph(
            "No security findings were recorded.",
            styles["AEGISBody"]
        ))

    for index, finding in enumerate(findings, 1):
        evidence = finding.get("evidence", {})

        if isinstance(evidence, dict):
            evidence_text = "; ".join(
                f"{key}: {value}"
                for key, value in evidence.items()
            )
        else:
            evidence_text = str(evidence)

        content = [
            Paragraph(
                f"{index}. {safe_text(finding.get('title'))}",
                styles["Heading3"]
            ),
            Paragraph(
                f"Severity: {safe_text(finding.get('severity'))} | "
                f"Type: {safe_text(finding.get('type'))}",
                styles["AEGISBody"]
            ),
            make_paragraph(
                "Description: " + finding.get("description", ""),
                styles["AEGISBody"]
            ),
            make_paragraph(
                "Evidence: " + evidence_text,
                styles["AEGISBody"]
            ),
            make_paragraph(
                "Impact: " + finding.get("impact", ""),
                styles["AEGISBody"]
            ),
            make_paragraph(
                "Confidence: " + finding.get("confidence", "Not available"),
                styles["AEGISBody"]
            ),
            make_paragraph(
                "Recommendation: " + finding.get("recommendation", ""),
                styles["AEGISBody"]
            ),
            Spacer(1, 4 * mm)
        ]

        story.append(KeepTogether(content))

    story.append(Paragraph(
        "4. Information Disclosure Findings",
        styles["AEGISSection"]
    ))

    if not disclosures:
        story.append(Paragraph(
            "No information disclosure findings were recorded. "
            "This does not prove that no information exposure exists.",
            styles["AEGISBody"]
        ))

    for index, finding in enumerate(disclosures, 1):
        story.append(KeepTogether([
            Paragraph(
                f"{index}. {safe_text(finding.get('title'))}",
                styles["Heading3"]
            ),
            make_paragraph(
                "Severity: " + finding.get("severity", "INFO"),
                styles["AEGISBody"]
            ),
            make_paragraph(
                "Details: " + finding.get("details", ""),
                styles["AEGISBody"]
            ),
            make_paragraph(
                "Impact: " + finding.get("impact", ""),
                styles["AEGISBody"]
            ),
            make_paragraph(
                "Evidence: " + json.dumps(
                    finding.get("evidence", {}),
                    ensure_ascii=False
                ),
                styles["AEGISSmall"]
            ),
            make_paragraph(
                "Recommendation: " + finding.get("recommendation", ""),
                styles["AEGISBody"]
            ),
            Spacer(1, 3 * mm)
        ]))

    story.append(Paragraph(
        "5. Remediation Tracking",
        styles["AEGISSection"]
    ))

    remediation_items = remediation.get("items", [])

    if remediation_items:
        remediation_rows = [["Finding", "Status", "Notes"]]

        for item in remediation_items:
            remediation_rows.append([
                safe_text(item.get("title")),
                safe_text(item.get("status")),
                safe_text(item.get("notes"))
            ])

        remediation_table = Table(
            remediation_rows,
            colWidths=[60 * mm, 30 * mm, 75 * mm],
            repeatRows=1
        )

        remediation_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#286da9")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#dce8f3")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 6)
        ]))

        story.append(remediation_table)
    else:
        story.append(Paragraph(
            "No remediation records were supplied for this report.",
            styles["AEGISBody"]
        ))

    story.append(Spacer(1, 10 * mm))

    story.append(Paragraph(
        "End of Report — AEGIS Automated Security Assessment Platform",
        styles["AEGISSmall"]
    ))

    document.build(story)

    if output_path:
        return Path(output_path).read_bytes()

    return buffer.getvalue()


def build_current_report(output_path=None):
    data = load_report_data()

    details = {
        "audit": data["audit"],
        "discovery": data["discovery"],
        "disclosure": data["disclosure"]
    }

    return build_pdf(details, output_path=output_path)


if __name__ == "__main__":
    output = REPORTS_DIR / "AEGIS_Assessment_Report.pdf"
    build_current_report(output)
    print(f"PDF report created: {output}")

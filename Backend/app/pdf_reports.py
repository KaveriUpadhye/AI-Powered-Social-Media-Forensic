
import os
import json
import html
from datetime import datetime

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)


def format_value(value):
    if isinstance(value, (dict, list)):
        value = json.dumps(value, indent=2, ensure_ascii=False)

    return html.escape(str(value)).replace("\n", "<br/>")


def add_details_table(elements, data, styles):

    table_data = [["Field", "Investigation Details"]]

    for key, value in data.items():

        if key == "investigations":
            continue

        table_data.append([
            Paragraph(format_value(key.replace("_", " ").title()), styles["Normal"]),
            Paragraph(format_value(value), styles["Normal"])
        ])

    if len(table_data) == 1:
        return

    table = Table(
        table_data,
        colWidths=[1.8 * inch, 4.7 * inch],
        repeatRows=1
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 7),
    ]))

    elements.append(table)


def generate_pdf_report(report_type, report_data):

    reports_folder = os.path.join(
        os.path.dirname(os.path.dirname(__file__)),
        "reports"
    )

    os.makedirs(reports_folder, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

    filename = f"{report_type}_investigation_{timestamp}.pdf"

    file_path = os.path.join(reports_folder, filename)

    document = SimpleDocTemplate(
        file_path,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()
    elements = []

    elements.append(
        Paragraph(
            "AI POWERED SOCIAL MEDIA FORENSIC",
            styles["Title"]
        )
    )

    elements.append(Spacer(1, 15))

    if report_type == "overall":

        elements.append(
            Paragraph("OVERALL INVESTIGATION REPORT", styles["Heading1"])
        )

        elements.append(Spacer(1, 10))

        add_details_table(elements, report_data, styles)

        investigations = report_data.get("investigations", [])

        for index, record in enumerate(investigations, start=1):

            elements.append(Spacer(1, 20))

            elements.append(
                Paragraph(
                    f"Investigation {index}: "
                    f"{format_value(record.get('type', 'Unknown'))}",
                    styles["Heading2"]
                )
            )

            add_details_table(elements, record, styles)

    else:

        elements.append(
            Paragraph(
                f"{report_type.upper()} INVESTIGATION REPORT",
                styles["Heading1"]
            )
        )

        elements.append(Spacer(1, 10))

        add_details_table(elements, report_data, styles)

    elements.append(Spacer(1, 25))

    elements.append(
        Paragraph(
            "Note: This is an automated forensic screening report. "
            "Findings require appropriate verification.",
            styles["Italic"]
        )
    )

    document.build(elements)

    return file_path

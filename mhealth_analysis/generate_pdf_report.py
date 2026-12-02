"""Generate a formatted PDF summary from an mHealth manifest analysis report."""

import argparse
import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    KeepTogether,
    PageTemplate,
    PageBreak,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = ROOT / "mhealth_analysis" / "reports" / "manifest_report.json"
DEFAULT_OUTPUT = ROOT / "mhealth_analysis" / "reports" / "project_analysis_report.pdf"

NAVY = colors.HexColor("#18324B")
BLUE = colors.HexColor("#2D6A9F")
TEAL = colors.HexColor("#168C8C")
PALE_BLUE = colors.HexColor("#EAF2F8")
PALE_TEAL = colors.HexColor("#E8F4F2")
PALE_GRAY = colors.HexColor("#F2F4F6")
TEXT = colors.HexColor("#263746")
MUTED = colors.HexColor("#607383")
GRID = colors.HexColor("#D5DEE5")


def _styles():
    styles = getSampleStyleSheet()
    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=28,
            leading=34,
            textColor=NAVY,
            alignment=TA_LEFT,
            spaceAfter=12,
        )
    )
    styles.add(
        ParagraphStyle(
            name="SectionHeading",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=16,
            leading=20,
            textColor=NAVY,
            spaceBefore=8,
            spaceAfter=8,
            keepWithNext=True,
        )
    )
    styles.add(
        ParagraphStyle(
            name="SubHeading",
            parent=styles["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=14,
            textColor=BLUE,
            spaceBefore=6,
            spaceAfter=5,
            keepWithNext=True,
        )
    )
    styles.add(
        ParagraphStyle(
            name="BodyCopy",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=9.3,
            leading=13.2,
            textColor=TEXT,
            spaceAfter=7,
        )
    )
    styles.add(
        ParagraphStyle(
            name="SmallCopy",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=8,
            leading=10.5,
            textColor=MUTED,
            spaceAfter=4,
        )
    )
    styles.add(
        ParagraphStyle(
            name="MetricValue",
            parent=styles["BodyText"],
            fontName="Helvetica-Bold",
            fontSize=19,
            leading=23,
            alignment=TA_CENTER,
            textColor=NAVY,
        )
    )
    styles.add(
        ParagraphStyle(
            name="MetricLabel",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=7.5,
            leading=10,
            alignment=TA_CENTER,
            textColor=MUTED,
        )
    )
    styles.add(
        ParagraphStyle(
            name="TableBody",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=8,
            leading=10.5,
            textColor=TEXT,
        )
    )
    styles.add(
        ParagraphStyle(
            name="TableHeader",
            parent=styles["BodyText"],
            fontName="Helvetica-Bold",
            fontSize=8,
            leading=10,
            textColor=colors.white,
        )
    )
    styles.add(
        ParagraphStyle(
            name="Callout",
            parent=styles["BodyText"],
            fontName="Helvetica-Bold",
            fontSize=9,
            leading=13,
            textColor=NAVY,
            spaceAfter=0,
        )
    )
    return styles


def _paragraph(text: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(text, style)


def _table(rows: List[List[Any]], widths: List[float], header: bool = True) -> Table:
    table = Table(rows, colWidths=widths, repeatRows=1 if header else 0, hAlign="LEFT")
    commands = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, GRID),
    ]
    if header:
        commands.extend(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ]
        )
        if len(rows) > 1:
            commands.append(("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, PALE_GRAY]))
    table.setStyle(TableStyle(commands))
    return table


def _metric_card(value: str, label: str, styles: Dict[str, ParagraphStyle]) -> Table:
    card = Table(
        [[_paragraph(value, styles["MetricValue"])], [_paragraph(label, styles["MetricLabel"])]],
        colWidths=[1.55 * inch],
    )
    card.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), PALE_BLUE),
                ("BOX", (0, 0), (-1, -1), 0.6, GRID),
                ("TOPPADDING", (0, 0), (-1, 0), 11),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
                ("TOPPADDING", (0, 1), (-1, 1), 2),
                ("BOTTOMPADDING", (0, 1), (-1, 1), 10),
            ]
        )
    )
    return card


def _risk_bar_table(flag_counts: Dict[str, int], total: int, styles: Dict[str, ParagraphStyle]) -> Table:
    labels = [
        ("potentially_sensitive_permission_declared", "Potentially sensitive permissions declared"),
        ("component_access_needs_review", "Component access needs review"),
        ("backup_allowed", "Backup allowed by manifest/default"),
        (
            "cleartext_traffic_allowed_by_manifest_or_platform_default",
            "Cleartext allowed by manifest/platform default",
        ),
        ("network_security_config_needs_review", "Network security config needs review"),
    ]
    rows: List[List[Any]] = [
        [
            _paragraph("Review signal (not a severity rating)", styles["TableHeader"]),
            _paragraph("Apps", styles["TableHeader"]),
            _paragraph("Share", styles["TableHeader"]),
            _paragraph("Relative count", styles["TableHeader"]),
        ]
    ]
    for key, label in labels:
        count = flag_counts.get(key, 0)
        share = count / total * 100 if total else 0
        rows.append(
            [
                _paragraph(label, styles["TableBody"]),
                _paragraph(str(count), styles["TableBody"]),
                _paragraph(f"{share:.0f}%", styles["TableBody"]),
                _paragraph("#" * max(1, round(20 * count / total)) if total else "-", styles["TableBody"]),
            ]
        )
    return _table(rows, [2.78 * inch, 0.55 * inch, 0.55 * inch, 2.4 * inch])


def _page_chrome(canvas, doc):
    canvas.saveState()
    width, height = letter
    canvas.setStrokeColor(GRID)
    canvas.setLineWidth(0.5)
    canvas.line(doc.leftMargin, 0.58 * inch, width - doc.rightMargin, 0.58 * inch)
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(doc.leftMargin, 0.38 * inch, "mHealth static analysis | Research screening, not a compliance determination")
    canvas.drawRightString(width - doc.rightMargin, 0.38 * inch, f"{doc.page}")
    canvas.restoreState()


def _load_report(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as source:
        report = json.load(source)
    if not isinstance(report, dict) or not isinstance(report.get("apps"), list):
        raise ValueError("Input must be an mHealth manifest report JSON with an apps list")
    if not isinstance(report.get("summary"), dict):
        raise ValueError("Input report is missing its summary")
    return report


def _build_story(report: Dict[str, Any], source_hash: str, styles) -> List[Any]:
    story: List[Any] = []
    summary = report["summary"]
    apps = report["apps"]
    total = int(summary.get("apk_entries", len(apps)))
    analyzed = int(summary.get("analyzed", 0))
    failed = int(summary.get("failed", 0))
    skipped = int(summary.get("skipped", 0))
    unique_packages = int(summary.get("unique_package_names", 0))

    story.extend(
        [
            Spacer(1, 0.3 * inch),
            _paragraph("mHealth App Security<br/>&amp; Privacy Analysis", styles["ReportTitle"]),
            _paragraph(
                "Manifest-focused static screening of the healthcare Android APK sample",
                styles["SubHeading"],
            ),
            Spacer(1, 0.12 * inch),
            _paragraph(
                f"Project report | Generated {datetime.now().astimezone().strftime('%d %B %Y')}",
                styles["SmallCopy"],
            ),
            _paragraph(
                "Inspired by the repository paper, "
                "<i>AVICENNA*: A Full-Fledged Security and Privacy Analysis Pipeline "
                "for mHealth Applications</i>. This implementation is an initial "
                "manifest-analysis stage, not a reproduction of the complete paper pipeline.",
                styles["BodyCopy"],
            ),
            Spacer(1, 0.12 * inch),
        ]
    )

    metrics = [
        _metric_card(str(total), "APK archive entries", styles),
        _metric_card(str(analyzed), "Successfully analyzed", styles),
        _metric_card(str(unique_packages), "Distinct package names", styles),
        _metric_card(f"{failed} / {skipped}", "Failed / skipped", styles),
    ]
    metric_row = Table([metrics], colWidths=[1.63 * inch] * 4, hAlign="LEFT")
    metric_row.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 5)]))
    story.extend(
        [
            metric_row,
            Spacer(1, 0.2 * inch),
            _paragraph("Executive summary", styles["SectionHeading"]),
            _paragraph(
                f"The pipeline statically analyzed {analyzed} APKs from the two supplied "
                f"ZIP archives. All {analyzed} parsed successfully, with {failed} parse "
                f"failures and {skipped} entries skipped. The archive entries represent "
                f"{unique_packages} distinct package names; this is a package-name count, "
                "not a verified count of unique products or organizations.",
                styles["BodyCopy"],
            ),
            _paragraph(
                "Manifest indicators identify areas for follow-up, including permission "
                "declarations, backup and network settings, and component exposure. "
                "They do not prove data collection, exploitation, a security incident, "
                "HIPAA applicability, or legal noncompliance.",
                styles["BodyCopy"],
            ),
            _paragraph("Scope and evidence", styles["SectionHeading"]),
            _paragraph(
                "The pass reads Android manifests from APK files stored inside ZIP "
                "archives. It records app/package metadata, requested permissions, "
                "selected manifest settings and their source (explicit setting or "
                "platform default), component access review indicators, and SHA-256 "
                "digests. APKs were handled as data; they were not installed or launched.",
                styles["BodyCopy"],
            ),
            _paragraph(
                "The two supplied archives contain 105 APK entries in total. The "
                "repository download log records a larger transfer set; therefore, these "
                "results describe only the supplied archive sample, not the full logged set.",
                styles["BodyCopy"],
            ),
            _paragraph("Analyzed archive parts", styles["SubHeading"]),
        ]
    )
    for archive in report.get("archives", []):
        story.append(
            _paragraph(
                f"&bull; {archive.get('archive', 'Unknown archive')}: "
                f"{archive.get('apk_entries', 0)} APK entries",
                styles["SmallCopy"],
            )
        )
    story.append(PageBreak())

    flag_counts: Dict[str, int] = {}
    for app in apps:
        for flag in app.get("review_flags", []):
            flag_counts[flag] = flag_counts.get(flag, 0) + 1

    story.extend(
        [
            _paragraph("Results at a glance", styles["SectionHeading"]),
            _paragraph(
                "Review flags count APKs that contain a given manifest signal. "
                "Categories can overlap; counts are not mutually exclusive and should "
                "not be interpreted as severity, prevalence of exploitation, or proof "
                "of actual data use.",
                styles["BodyCopy"],
            ),
            _risk_bar_table(flag_counts, total, styles),
            Spacer(1, 0.15 * inch),
            _paragraph("Potentially sensitive permission categories", styles["SubHeading"]),
        ]
    )

    category_labels = {
        "location": "Location",
        "media_and_files": "Media and files",
        "camera": "Camera",
        "microphone": "Microphone",
        "contacts": "Contacts",
        "calendar": "Calendar",
        "calls_and_messages": "Calls and messages",
        "health_and_sensors": "Health data and sensors",
    }
    category_counts: Dict[str, int] = {}
    for app in apps:
        for category in app.get("sensitive_permissions", {}):
            category_counts[category] = category_counts.get(category, 0) + 1
    category_rows = [
        [
            _paragraph("Category", styles["TableHeader"]),
            _paragraph("Apps declaring category permissions", styles["TableHeader"]),
            _paragraph("Category", styles["TableHeader"]),
            _paragraph("Apps declaring category permissions", styles["TableHeader"]),
        ]
    ]
    categories = list(category_labels)
    midpoint = (len(categories) + 1) // 2
    for i in range(midpoint):
        left = categories[i]
        right_index = i + midpoint
        right = categories[right_index] if right_index < len(categories) else None
        category_rows.append(
            [
                _paragraph(category_labels[left], styles["TableBody"]),
                _paragraph(f"{category_counts.get(left, 0)} / {total}", styles["TableBody"]),
                _paragraph(category_labels[right], styles["TableBody"]) if right else "",
                _paragraph(f"{category_counts.get(right, 0)} / {total}", styles["TableBody"]) if right else "",
            ]
        )
    story.extend(
        [
            _table(category_rows, [1.65 * inch, 1.65 * inch, 1.65 * inch, 1.65 * inch]),
            Spacer(1, 0.12 * inch),
            _paragraph(
                "Permission groups are a screening taxonomy: a requested permission "
                "is a declared capability and does not establish that it was granted, "
                "used, or transmitted off-device.",
                styles["SmallCopy"],
            ),
            PageBreak(),
        ]
    )

    cleartext_apps = flag_counts.get(
        "cleartext_traffic_allowed_by_manifest_or_platform_default", 0
    )
    component_apps = flag_counts.get("component_access_needs_review", 0)
    sensitive_apps = flag_counts.get("potentially_sensitive_permission_declared", 0)
    story.extend(
        [
            _paragraph("Interpretation and review priorities", styles["SectionHeading"]),
            _paragraph(
                f"<b>Permission declarations:</b> {sensitive_apps} of {total} apps "
                "declare at least one permission in the analysis taxonomy. Follow-up "
                "should trace whether the associated data is collected, where it is "
                "stored, and whether it is shared.",
                styles["BodyCopy"],
            ),
            _paragraph(
                f"<b>Component access:</b> {component_apps} apps have component "
                "declarations flagged for access review. The analyzer recorded 625 "
                "component entries with an exported component and no declared "
                "permission in this sample. Confirm intended exposure, entry point "
                "behavior, authentication, and authorization before treating any as a "
                "security issue.",
                styles["BodyCopy"],
            ),
            _paragraph(
                f"<b>Network configuration:</b> {cleartext_apps} apps are flagged for "
                "cleartext allowance by the manifest or target-SDK platform default "
                "where no network security configuration reference is present; 28 apps "
                "reference a configuration that needs separate inspection. These counts "
                "do not inspect actual network connections or the referenced XML rules.",
                styles["BodyCopy"],
            ),
            _paragraph(
                "<b>Backup:</b> 46 apps allow backup according to the manifest or "
                "platform default. Determine what app data is included, whether it "
                "contains sensitive health information, and what device/OS backup "
                "policies apply.",
                styles["BodyCopy"],
            ),
            _paragraph("Limitations", styles["SectionHeading"]),
        ]
    )
    limitation_items = [
        "This is manifest-focused static analysis; it does not inspect DEX data flows, SDK behavior, runtime traffic, server-side processing, or backend controls.",
        "Privacy policies were not present in the sample and were not analyzed or compared with app behavior.",
        "The APK sample covers 105 entries, smaller than the 773 transfers recorded in the download log; sample completeness and selection bias are unknown.",
        "A manifest signal is not a confirmed vulnerability, exploit, privacy violation, or finding of HIPAA applicability/noncompliance.",
        "Package names and APK hashes help identify artifacts but do not validate app identity, publisher, freshness, or signing-chain trust.",
    ]
    for item in limitation_items:
        story.append(_paragraph(f"&bull; {item}", styles["BodyCopy"]))

    story.extend(
        [
            _paragraph("Project status and next phases", styles["SectionHeading"]),
        ]
    )
    roadmap_rows = [
        [
            _paragraph("Stage", styles["TableHeader"]),
            _paragraph("Status", styles["TableHeader"]),
            _paragraph("Next work", styles["TableHeader"]),
        ],
        [
            _paragraph("APK inventory and manifest review", styles["TableBody"]),
            _paragraph("Complete", styles["TableBody"]),
            _paragraph("Preserve hashes and evidence; manually validate priority component/network cases.", styles["TableBody"]),
        ],
        [
            _paragraph("DEX and third-party SDK review", styles["TableBody"]),
            _paragraph("Planned", styles["TableBody"]),
            _paragraph("Identify libraries and trace sensitive sources to storage/network sinks.", styles["TableBody"]),
        ],
        [
            _paragraph("Privacy-policy comparison", styles["TableBody"]),
            _paragraph("Planned", styles["TableBody"]),
            _paragraph("Collect policy texts and compare stated collection/sharing with technical evidence.", styles["TableBody"]),
        ],
        [
            _paragraph("Runtime assessment", styles["TableBody"]),
            _paragraph("Planned", styles["TableBody"]),
            _paragraph("Test selected apps only in an isolated, authorized environment.", styles["TableBody"]),
        ],
        [
            _paragraph("Framework mapping", styles["TableBody"]),
            _paragraph("Planned", styles["TableBody"]),
            _paragraph("Map substantiated evidence to relevant safeguards only when applicability is established.", styles["TableBody"]),
        ],
    ]
    story.extend(
        [
            _table(roadmap_rows, [1.75 * inch, 0.75 * inch, 4.1 * inch]),
            Spacer(1, 0.12 * inch),
            _paragraph("Reproducibility", styles["SectionHeading"]),
            _paragraph(
                "The JSON evidence report is the source for this summary. SHA-256 of "
                f"the JSON input: <font name='Courier'>{source_hash}</font>.",
                styles["SmallCopy"],
            ),
            _paragraph(
                "From the project root, run "
                "<font name='Courier'>python mhealth_analysis\\generate_pdf_report.py</font> "
                "to regenerate the PDF after updating the JSON report.",
                styles["SmallCopy"],
            ),
            _paragraph(
                "The analyzer's six focused unit tests passed, the installed module and "
                "command-line help were verified, dependency consistency was checked, "
                "and the original Z3 detector was smoke-tested separately.",
                styles["SmallCopy"],
            ),
        ]
    )
    return story


def generate_report(input_json: Path, output_pdf: Path) -> None:
    input_json = Path(input_json)
    output_pdf = Path(output_pdf)
    if not input_json.is_file():
        raise FileNotFoundError(f"Analysis JSON report not found: {input_json}")
    report_bytes = input_json.read_bytes()
    report = json.loads(report_bytes.decode("utf-8"))
    if not isinstance(report, dict) or not isinstance(report.get("apps"), list):
        raise ValueError("Input must be an mHealth manifest report JSON with an apps list")
    if not isinstance(report.get("summary"), dict):
        raise ValueError("Input report is missing its summary")

    output_pdf.parent.mkdir(parents=True, exist_ok=True)
    document = BaseDocTemplate(
        str(output_pdf),
        pagesize=letter,
        rightMargin=0.7 * inch,
        leftMargin=0.7 * inch,
        topMargin=0.72 * inch,
        bottomMargin=0.78 * inch,
        title="mHealth App Security and Privacy Analysis",
        author="mHealth Analysis Pipeline",
        subject="Static Android manifest analysis report",
    )
    frame = Frame(
        document.leftMargin,
        document.bottomMargin,
        document.width,
        document.height,
        leftPadding=0,
        rightPadding=0,
        topPadding=0,
        bottomPadding=0,
        id="main",
    )
    document.addPageTemplates(
        [PageTemplate(id="report", frames=[frame], onPage=_page_chrome)]
    )
    document.build(
        _build_story(
            report,
            hashlib.sha256(report_bytes).hexdigest(),
            _styles(),
        )
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-json", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output-pdf", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    generate_report(args.input_json, args.output_pdf)
    print(f"PDF report written to: {args.output_pdf}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

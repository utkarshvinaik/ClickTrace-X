from flask import Blueprint, request, jsonify, send_file
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
from io import BytesIO
from xml.sax.saxutils import escape
from universal_qr import analyze_content

report_bp = Blueprint("report_bp", __name__)


@report_bp.route("/api/investigation-report", methods=["POST"])
def investigation_report():
    data = request.get_json(silent=True) or {}
    content = data.get("content")

    if not isinstance(content, str) or not content.strip():
        return jsonify({"error": "No QR content provided."}), 400

    if len(content) > 10000:
        return jsonify({"error": "QR content too large."}), 413

    result = analyze_content(content)

    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=(595, 842))
    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph(
        "ClickTrace X - QR Security Investigation Report",
        styles["Title"]
    ))
    story.append(Spacer(1, 20))

    def add_field(label, value):
        story.append(Paragraph(
            "<b>" + escape(str(label)) + ":</b> " +
            escape(str(value)),
            styles["BodyText"]
        ))
        story.append(Spacer(1, 10))

    add_field("QR Type", result["type"])
    add_field("Decoded Content", result["content"])
    add_field("Security Assessment", result["verdict"])

    if result["score"] is not None:
        add_field("Heuristic Risk Score", str(result["score"]) + "/100")

    story.append(Paragraph("Detected Findings", styles["Heading2"]))
    for finding in result["findings"]:
        add_field("-", finding)

    story.append(Spacer(1, 10))
    story.append(Paragraph("Safety Recommendations", styles["Heading2"]))
    for recommendation in result["recommendations"]:
        add_field("-", recommendation)

    story.append(Spacer(1, 20))
    story.append(Paragraph(
        "Disclaimer: This is a rule-based educational analysis. "
        "It does not guarantee that a QR code or destination is safe.",
        styles["Italic"]
    ))

    doc.build(story)
    buffer.seek(0)

    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="ClickTrace_X_Investigation_Report.pdf"
    )

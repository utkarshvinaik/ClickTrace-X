from flask import Blueprint, request, jsonify
from urllib.parse import urlparse, parse_qs, unquote
import cv2
import numpy as np
import ipaddress
import re

universal_qr = Blueprint("universal_qr", __name__)

MAX_SIZE = 5 * 1024 * 1024


def analyze_url(value):
    try:
        url = urlparse(value)
        host = url.hostname or ""
    except ValueError:
        return ["Malformed URL"], 0

    findings = []
    score = 0

    if url.scheme == "http":
        score += 20
        findings.append("Connection does not use HTTPS.")

    try:
        ipaddress.ip_address(host)
        score += 25
        findings.append("Destination uses an IP address.")
    except ValueError:
        pass

    keywords = [
        "verify-account", "urgent-login",
        "free-gift", "claim-prize",
        "account-suspended", "verify-now",
        "track-location"
    ]

    for word in keywords:
        if word in value.lower():
            score += 15
            findings.append("Suspicious keyword: " + word)

    if len(value) > 120:
        score += 15
        findings.append("Unusually long URL.")

    if url.username or url.password:
        score += 20
        findings.append("Embedded URL credentials detected.")

    if not findings:
        findings.append(
            "No obvious URL warning signs detected."
        )

    return findings, min(score, 100)


def analyze_content(content):
    value = content.strip()
    lower = value.lower()

    result = {
        "type": "Text",
        "content": content,
        "details": {},
        "score": None,
        "verdict": "Informational",
        "findings": [],
        "recommendations": []
    }

    if lower.startswith(("http://", "https://")):
        result["type"] = "Website URL"
        findings, score = analyze_url(value)
        result["findings"] = findings
        result["score"] = score
        result["verdict"] = (
            "High Risk" if score >= 50 else
            "Caution" if score >= 20 else
            "No Obvious Flags"
        )
        result["details"] = {
            "hostname": urlparse(value).hostname
        }
        result["recommendations"] = [
            "Verify the website through an official source.",
            "Do not enter passwords on unfamiliar websites.",
            "A low risk score does not guarantee safety."
        ]

    elif lower.startswith("upi://pay"):
        result["type"] = "UPI Payment"
        params = parse_qs(urlparse(value).query)
        result["details"] = {
            "payee_vpa": params.get("pa", ["Not specified"])[0],
            "payee_name": params.get("pn", ["Not specified"])[0],
            "amount": params.get("am", ["Not specified"])[0],
            "currency": params.get("cu", ["INR"])[0]
        }
        result["verdict"] = "Verification Required"
        result["findings"] = [
            "Payment destination extracted.",
            "Payee identity has not been independently verified."
        ]
        result["recommendations"] = [
            "Verify the recipient inside your payment app.",
            "Confirm the amount before authorizing payment.",
            "Never enter your UPI PIN to receive money."
        ]

    elif value.upper().startswith("WIFI:"):
        result["type"] = "Wi-Fi Configuration"
        fields = {}
        for match in re.finditer(
            r"(?:^|;)([STPH]):((?:\\.|[^;])*)", value[5:]
        ):
            fields[match.group(1)] = match.group(2)

        security = fields.get("T", "Unknown")
        result["details"] = {
            "ssid": fields.get("S", "Unknown"),
            "security": security,
            "hidden": fields.get("H", "false")
        }
        result["verdict"] = "Review Network"
        result["findings"] = [
            "Wi-Fi configuration detected.",
            "Network ownership cannot be verified from QR alone."
        ]
        if security.lower() in ("nopass", ""):
            result["findings"].append(
                "QR specifies an open network."
            )
        result["recommendations"] = [
            "Confirm the network name with its owner.",
            "Avoid sensitive activities on untrusted networks."
        ]

    elif lower.startswith("geo:"):
        result["type"] = "Geographic Location"
        result["details"] = {
            "coordinates": value[4:].split("?")[0]
        }
        result["verdict"] = "Privacy Review"
        result["findings"] = [
            "QR contains geographic coordinates."
        ]
        result["recommendations"] = [
            "Check whether sharing this location is appropriate."
        ]

    elif lower.startswith(("begin:vcard", "mecard:")):
        result["type"] = "Contact"
        result["verdict"] = "Review Contact"
        result["findings"] = [
            "QR contains contact information."
        ]
        result["recommendations"] = [
            "Verify the contact before saving or trusting it."
        ]

    elif lower.startswith(("mailto:", "tel:", "sms:")):
        result["type"] = "Communication"
        result["verdict"] = "Review Destination"
        result["findings"] = [
            "QR contains a communication action."
        ]
        result["recommendations"] = [
            "Verify the recipient before sending information."
        ]

    else:
        result["findings"] = [
            "QR contains text or an unsupported data format."
        ]
        result["recommendations"] = [
            "Review the decoded content before using it."
        ]

    return result


@universal_qr.route("/api/universal-qr", methods=["POST"])
def universal_scan():
    file = request.files.get("qr_image")

    if file is None or not file.filename:
        return jsonify({"error": "Select a QR image."}), 400

    raw = file.read(MAX_SIZE + 1)

    if len(raw) > MAX_SIZE:
        return jsonify({"error": "Maximum size is 5 MB."}), 413

    image = cv2.imdecode(
        np.frombuffer(raw, dtype=np.uint8),
        cv2.IMREAD_COLOR
    )

    if image is None:
        return jsonify({"error": "Invalid image."}), 400

    height, width = image.shape[:2]
    if height * width > 12000000:
        return jsonify({"error": "Image resolution too large."}), 400

    content, points, _ = (
        cv2.QRCodeDetector().detectAndDecode(image)
    )

    if not content:
        return jsonify({"error": "QR code not detected."}), 400

    return jsonify(analyze_content(content))

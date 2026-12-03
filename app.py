from investigation_report import report_bp
from universal_qr import universal_qr

from flask import (
    Flask,
    request,
    jsonify,
    render_template,
    render_template_string
)

from sharing import (
    sharing,
    share_sessions,
    session_is_active
)

from werkzeug.security import check_password_hash
from urllib.parse import urlparse

import cv2
import numpy as np
import ipaddress
import secrets
import time
import html

app = Flask(__name__)
app.register_blueprint(report_bp)
app.register_blueprint(universal_qr)
# Location sharing disabled

# Disabled: @app.route("/weather")
def weather_page():
    return render_template("weather.html")



# Maximum QR image size: 5 MB
MAX_QR_SIZE = 5 * 1024 * 1024
app.config["MAX_CONTENT_LENGTH"] = MAX_QR_SIZE + 1024 * 1024

# Temporary storage for local demonstrations
sessions = {}

# ----------------------------------------
# COMMON PAGE DESIGN
# ----------------------------------------

STYLE = """
<style>
* {
    box-sizing: border-box;
}

body {
    background: #17191d;
    color: #f4ede8;
    font-family: Arial, sans-serif;
    margin: 0;
    text-align: center;
}

nav {
    background: #24252a;
    padding: 20px;
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 12px;
}

nav a {
    color: #d6b9a9;
    text-decoration: none;
    margin: 8px;
}

h1 {
    color: #f4ede8;
}

h2 {
    color: #d6b9a9;
}

main {
    padding: 25px 15px;
}

.card {
    background: #24252a;
    border: 1px solid #403b42;
    border-radius: 16px;
    padding: 25px;
    margin: 20px auto;
    max-width: 750px;
}

button, .btn {
    background: #d6b9a9;
    color: #302338;
    border: none;
    border-radius: 10px;
    padding: 12px 20px;
    margin: 8px;
    cursor: pointer;
    text-decoration: none;
    display: inline-block;
    font-weight: bold;
}

input {
    padding: 12px;
    border-radius: 8px;
    width: 90%;
    max-width: 450px;
}

#map {
    height: 400px;
    width: 100%;
    border-radius: 12px;
    margin-top: 20px;
}

a {
    color: #d6b9a9;
}

.success {
    color: #a6c6b4;
}

.warning {
    color: #e39a9f;
}

footer {
    padding: 25px;
    color: #b3acb1;
}
</style>
"""

NAV = """
<nav>
    <strong>ClickTrace X</strong>
    <div>
        <a href="/">Home</a>
        <a href="/dashboard">Dashboard</a>
        <a href="/scanner">URL Scanner</a>
        <a href="/qr-scanner">QR Scanner</a>
        <a href="/event-demo">Event Demo</a>
        <a href="/location-dashboard">Location Map</a>
        <a href="/generate-link">Generate Link</a>
        <a href="/privacy">Privacy</a>
    </div>
</nav>
"""


def page(title, content, map_enabled=False):
    maps = """
    <link rel="stylesheet"
    href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
    """ if map_enabled else ""

    scripts = """
    <script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
    """ if map_enabled else ""

    return render_template_string(
        "<!DOCTYPE html><html><head>"
        "<meta charset='utf-8'>"
        "<meta name='viewport' "
        "content='width=device-width,initial-scale=1'>"
        "<title>{{ title }}</title>"
        + maps + STYLE +
        "</head><body>" + NAV +
        scripts +
        "<main>" + content + "</main>"
        "<footer>ClickTrace X - Educational Security Lab</footer>"
        "</body></html>",
        title=title
    )


# ----------------------------------------
# MAIN DASHBOARD
# ----------------------------------------

@app.route("/")
def home():
    return render_template("control_center.html")


@app.route("/control-center")
def control_center():
    return render_template("control_center.html")


@app.route("/dashboard")
def dashboard():
    return render_template("control_center.html")


# ----------------------------------------
# EVENT REGISTRATION ATTACK DEMO
# ----------------------------------------

@app.route("/event-demo")
def event_demo():
    return render_template("event_demo.html")


# ----------------------------------------
# URL RISK ANALYSIS
# ----------------------------------------

def scan_url(url):
    url = url.strip()

    if not url:
        return "Invalid URL", 0, [
            "Please enter a URL."
        ]

    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlparse(url)
        host = parsed.hostname
    except ValueError:
        return "Invalid URL", 0, [
            "Unable to parse URL."
        ]

    warnings = []
    score = 0

    if parsed.scheme not in ("http", "https"):
        return "Invalid URL", 0, [
            "Unsupported URL scheme."
        ]

    if not host or " " in host:
        return "Invalid URL", 0, [
            "Invalid hostname."
        ]

    if parsed.scheme == "http":
        score += 20
        warnings.append(
            "HTTPS is not enabled."
        )

    try:
        ipaddress.ip_address(host)
        score += 25
        warnings.append(
            "IP address used instead of domain."
        )
    except ValueError:
        pass

    keywords = [
        "urgent-login",
        "verify-account",
        "free-gift",
        "track-location",
        "verify-now",
        "claim-prize",
        "account-suspended"
    ]

    for word in keywords:
        if word in url.lower():
            score += 15
            warnings.append(
                "Suspicious keyword: " + word
            )

    if len(url) > 120:
        score += 15
        warnings.append(
            "Unusually long URL."
        )

    if "@" in parsed.netloc:
        score += 20
        warnings.append(
            "URL contains an @ symbol."
        )

    score = min(score, 100)

    if score >= 50:
        status = "High Risk"
    elif score >= 20:
        status = "Caution"
    else:
        status = "No Obvious Flags"

    if not warnings:
        warnings.append(
            "No obvious flags found. "
            "Safety is not guaranteed."
        )

    return status, score, warnings


# ----------------------------------------
# URL SCANNER PAGE
# ----------------------------------------

@app.route("/scanner", methods=["GET", "POST"])
def scanner():
    result = ""

    if request.method == "POST":
        url = request.form.get("url", "")

        status, score, warnings = scan_url(url)

        items = "".join(
            "<li>" + html.escape(w) + "</li>"
            for w in warnings
        )

        result = f"""
        <div class="card">
            <h2>Scan Result</h2>
            <h3>{html.escape(status)}</h3>
            <h2>Risk Score: {score}/100</h2>
            <ul>{items}</ul>
        </div>
        """

    return page("URL Scanner", """
    <h1>Suspicious URL Scanner</h1>

    <div class="card">
        <form method="POST">
            <input
                name="url"
                placeholder="Enter URL"
                required
            >
            <br><br>
            <button type="submit">
                Analyze URL
            </button>
        </form>
    </div>
    """ + result)


# ----------------------------------------
# QR IMAGE SCANNER API
# ----------------------------------------

@app.route("/qr-scan", methods=["POST"])
def qr_scan():
    if "qr_image" not in request.files:
        return jsonify({
            "error": "No QR image uploaded"
        }), 400

    file = request.files["qr_image"]

    if not file.filename:
        return jsonify({
            "error": "No file selected"
        }), 400

    if file.mimetype not in (
        "image/png",
        "image/jpeg"
    ):
        return jsonify({
            "error": "Upload a PNG or JPEG image"
        }), 400

    image_bytes = file.read(MAX_QR_SIZE + 1)

    if len(image_bytes) > MAX_QR_SIZE:
        return jsonify({
            "error": "Maximum image size is 5 MB"
        }), 413

    image_array = np.frombuffer(
        image_bytes,
        dtype=np.uint8
    )

    image = cv2.imdecode(
        image_array,
        cv2.IMREAD_COLOR
    )

    if image is None:
        return jsonify({
            "error": "Invalid image"
        }), 400

    height, width = image.shape[:2]

    if height * width > 12000000:
        return jsonify({
            "error": "Image resolution is too large"
        }), 400

    detector = cv2.QRCodeDetector()

    decoded_url, points, _ = (
        detector.detectAndDecode(image)
    )

    if not decoded_url:
        return jsonify({
            "error": "QR code not detected"
        }), 400

    status, score, warnings = scan_url(
        decoded_url
    )

    return jsonify({
        "decoded_url": decoded_url,
        "status": status,
        "score": score,
        "warnings": warnings
    })


# ----------------------------------------
# QR SCANNER PAGE
# ----------------------------------------

@app.route("/qr-scanner")
def qr_scanner_page():
    return page("QR Security Scanner", """
    <h1>QR Code Security Scanner</h1>

    <div class="card">
        <h2>Upload QR Code</h2>

        <p>
            Upload a PNG or JPEG QR image.
            We will reveal its destination
            and check basic warning signs.
        </p>

        <input
            type="file"
            id="qrImage"
            accept="image/png,image/jpeg"
        >

        <br><br>

        <button onclick="scanQR()">
            Analyze QR Code
        </button>

        <div id="qrResult"></div>
    </div>

    <script>
    async function scanQR() {
        const input = document.getElementById("qrImage");
        const result = document.getElementById("qrResult");

        if (!input.files.length) {
            result.textContent = "Select a QR image first.";
            return;
        }

        result.textContent = "Analyzing QR code...";

        const formData = new FormData();
        formData.append("qr_image", input.files[0]);

        try {
            const response = await fetch("/qr-scan", {
                method: "POST",
                body: formData
            });

            const data = await response.json();

            if (!response.ok) {
                result.textContent =
                    data.error || "QR scan failed.";
                return;
            }

            result.replaceChildren();

            const title = document.createElement("h3");
            title.textContent =
                data.status + " - " + data.score + "/100";

            const url = document.createElement("p");
            url.textContent =
                "QR Destination: " + data.decoded_url;

            const list = document.createElement("ul");

            data.warnings.forEach(warning => {
                const item = document.createElement("li");
                item.textContent = warning;
                list.appendChild(item);
            });

            result.append(title, url, list);

        } catch (error) {
            result.textContent =
                "Unable to connect to scanner.";
        }
    }
    </script>
    """)


# ----------------------------------------
# EDUCATIONAL ATTACK LAB
# ----------------------------------------

@app.route("/attack", methods=["GET", "POST"])
def attack():
    result = ""

    if request.method == "POST":
        token = secrets.token_urlsafe(16)

        sessions[token] = {
            "active": True,
            "created": time.time(),
            "location": None
        }

        result = """
        <div class="card">
            <h2>Test Session Created</h2>
            <p>
                Consent-based location
                demonstration ready.
            </p>
        </div>
        """

    return page("Attack Simulation", """
    <h1>Attack Simulation Lab</h1>

    <div class="card">
        <h2>Event Registration QR Scenario</h2>

        <p>
            Demonstrate how a QR code can redirect
            students to an unfamiliar event
            registration website.
        </p>

        <a class="btn" href="/event-demo">
            Open Event Demo
        </a>

        <a class="btn" href="/qr-scanner">
            Scan QR Code
        </a>
    </div>

    <div class="card">
        <h2>Location Privacy Demonstration</h2>

        <form method="POST">
            <button type="submit">
                Create Test Session
            </button>
        </form>
    </div>
    """ + result)


# ----------------------------------------
# LOCAL LOCATION SESSION API
# ----------------------------------------

# Disabled legacy route: /create
def create_session():
    token = secrets.token_urlsafe(16)

    sessions[token] = {
        "active": True,
        "created": time.time(),
        "location": None
    }

    return jsonify({
        "token": token
    })


# Disabled legacy route: /location
def save_location():
    data = request.get_json(silent=True) or {}
    token = data.get("token")

    session = sessions.get(token)

    if not session or not session["active"]:
        return jsonify({
            "error": "Session inactive"
        }), 403

    try:
        lat = float(data["lat"])
        lng = float(data["lng"])
    except (KeyError, ValueError, TypeError):
        return jsonify({
            "error": "Invalid coordinates"
        }), 400

    if not (
        -90 <= lat <= 90
        and -180 <= lng <= 180
    ):
        return jsonify({
            "error": "Invalid coordinates"
        }), 400

    session["location"] = {
        "lat": lat,
        "lng": lng,
        "timestamp": time.time()
    }

    return jsonify({
        "success": True
    })


# Disabled legacy route: /stop
def stop_session():
    data = request.get_json(silent=True) or {}
    token = data.get("token")

    session = sessions.get(token)

    if not session:
        return jsonify({
            "error": "Session not found"
        }), 404

    session["active"] = False
    session["location"] = None

    return jsonify({
        "success": True
    })


# ----------------------------------------
# LOCATION DASHBOARD
# ----------------------------------------

# Disabled: @app.route("/location-dashboard")
def location_dashboard():
    return page("Location Dashboard", """
    <h1>Location Security Dashboard</h1>

    <div class="card">
        <h2>Location Monitor</h2>

        <p>
            Open the main ClickTrace X dashboard
            to manage consent-based sharing.
        </p>

        <a class="btn" href="/control-center">
            Open Control Center
        </a>
    </div>
    """)


# ----------------------------------------
# PRIVACY SHIELD
# ----------------------------------------

@app.route("/privacy")
def privacy():
    return page("Privacy Shield", """
    <h1>Privacy Shield</h1>

    <div class="card">
        <p>
            Manage consent-based location sharing,
            approximate coordinates and session controls.
        </p>

        <a class="btn" href="/control-center">
            Open Privacy Controls
        </a>
    </div>
    """)


# ----------------------------------------
# LOCATION SHARING LINK GENERATOR
# ----------------------------------------

# Disabled: @app.route("/generate-link")
def generate_link_page():
    return page("Generate Link", """
    <h1>Location Sharing Link Generator</h1>

    <div class="card">
        <p>
            Create a temporary,
            consent-based location sharing link.
        </p>

        <button onclick="generateLink()">
            Generate Link
        </button>

        <div id="linkResult"></div>
    </div>

    <script>
    async function generateLink() {
        const result = document.getElementById("linkResult");
        result.textContent = "Generating...";

        try {
            const response = await fetch("/sharing/create", {
                method: "POST"
            });

            if (!response.ok) {
                throw new Error("Unable to create link");
            }

            const data = await response.json();

            result.replaceChildren();

            const shareLink = document.createElement("a");
            shareLink.href = data.share_url;
            shareLink.textContent = "Open Sharing Link";

            const viewerLink = document.createElement("a");
            viewerLink.href =
                "/viewer/" + encodeURIComponent(data.token);

            viewerLink.textContent =
                "Open Protected Viewer";

            const password = document.createElement("p");
            password.textContent =
                "Viewer Password: " + data.viewer_password;

            result.append(
                shareLink,
                document.createElement("br"),
                viewerLink,
                password
            );

        } catch (error) {
            result.textContent =
                "Link generation failed.";
        }
    }
    </script>
    """)


# ----------------------------------------
# PASSWORD-PROTECTED LOCATION VIEWER
# ----------------------------------------

# Disabled: @app.route("/viewer/<token>")
def location_viewer(token):
    session = share_sessions.get(token)

    if not session_is_active(session):
        return page(
            "Session Expired",
            "<h2>Session expired or stopped.</h2>"
        ), 403

    content = """
    <h1>Protected Location Viewer</h1>

    <div class="card">
        <h2>Viewer Authentication</h2>

        <input
            type="password"
            id="viewerPassword"
            placeholder="Viewer Password"
        >

        <br><br>

        <button onclick="startViewer()">
            Unlock Location Viewer
        </button>

        <p id="status"></p>
    </div>

    <div class="card">
        <h2>Shared Location</h2>
        <p id="location">
            Enter password to view location.
        </p>
        <p id="mapLink"></p>
    </div>

    <script>
    const token = {{ token | tojson }};
    let viewerPassword = "";
    let refreshTimer = null;

    async function updateLocation() {
        try {
            const response = await fetch(
                "/viewer-data/" + encodeURIComponent(token),
                {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json"
                    },
                    body: JSON.stringify({
                        password: viewerPassword
                    })
                }
            );

            if (!response.ok) {
                document.getElementById("status").innerText =
                    "Incorrect password or session expired.";

                if (refreshTimer) {
                    clearInterval(refreshTimer);
                    refreshTimer = null;
                }

                return;
            }

            const data = await response.json();

            document.getElementById("status").innerText =
                "Viewer unlocked.";

            if (!data.location) {
                document.getElementById("location").innerText =
                    "Waiting for location...";
                return;
            }

            const lat = data.location.lat;
            const lng = data.location.lng;

            document.getElementById("location").innerText =
                "Latitude: " + lat +
                ", Longitude: " + lng;

            const url =
                "https://www.openstreetmap.org/?mlat=" +
                encodeURIComponent(lat) +
                "&mlon=" +
                encodeURIComponent(lng);

            const link = document.createElement("a");
            link.href = url;
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            link.innerText = "View on Map";

            document.getElementById("mapLink")
                .replaceChildren(link);

        } catch (error) {
            document.getElementById("status").innerText =
                "Unable to connect to server.";
        }
    }

    function startViewer() {
        viewerPassword =
            document.getElementById("viewerPassword").value;

        if (!viewerPassword) {
            alert("Please enter viewer password.");
            return;
        }

        if (refreshTimer) {
            clearInterval(refreshTimer);
        }

        updateLocation();

        refreshTimer = setInterval(
            updateLocation,
            3000
        );
    }
    </script>
    """

    return render_template_string(
        "<!DOCTYPE html><html><head>"
        "<meta name='viewport' "
        "content='width=device-width,initial-scale=1'>"
        "<title>Protected Location Viewer</title>"
        + STYLE +
        "</head><body>" + NAV +
        "<main>" + content + "</main>"
        "</body></html>",
        token=token
    )


# ----------------------------------------
# VIEWER AUTHENTICATION API
# ----------------------------------------

# Disabled: @app.route("/viewer-data/<token>", methods=["POST"])
def viewer_data(token):
    session = share_sessions.get(token)

    if not session_is_active(session):
        return jsonify({
            "error": "Session expired or stopped"
        }), 403

    data = request.get_json(silent=True) or {}
    password = data.get("password", "")

    password_hash = session.get(
        "viewer_password_hash"
    )

    if not password_hash:
        return jsonify({
            "error": "Viewer authentication unavailable"
        }), 403

    if not check_password_hash(
        password_hash,
        password
    ):
        return jsonify({
            "error": "Incorrect viewer password"
        }), 403

    return jsonify({
        "location": session["location"]
    })


# ----------------------------------------
# START FLASK
# ----------------------------------------

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=8080,
        debug=False
    )

@app.route("/attack-defense")
def attack_defense_lab():
    return render_template("attack_defense.html")

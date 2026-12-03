from werkzeug.security import generate_password_hash, check_password_hash
from flask import Blueprint, request, jsonify, render_template_string
import secrets
import time

sharing = Blueprint("sharing", __name__)

# Temporary storage for demonstration
share_sessions = {}

# Session security settings
SESSION_LIFETIME = 15 * 60

def session_is_active(session):
    if not session:
        return False

    if not session.get("active", False):
        return False

    if time.time() - session["created"] > SESSION_LIFETIME:
        session["active"] = False
        session["location"] = None
        return False

    return True




@sharing.route("/sharing/create", methods=["POST"])
def create_share_link():
    token = secrets.token_urlsafe(24)

    # Generate viewer password
    viewer_password = secrets.token_urlsafe(12)
    viewer_password_hash = generate_password_hash(viewer_password)

    share_sessions[token] = {
        "active": True,
        "created": time.time(),
        "location": None,
        "viewer_password_hash": viewer_password_hash
    }

    return jsonify({
        "token": token,
        "share_url": request.host_url + "sharing/" + token,
        "viewer_password": viewer_password
    })



@sharing.route("/sharing/<token>")
def sharing_page(token):
    session = share_sessions.get(token)

    if not session_is_active(session):
        return "Sharing session expired or stopped.", 404

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
        <meta name="viewport"
              content="width=device-width, initial-scale=1">
        <title>ClickTrace X - Location Sharing</title>
        <style>
            body {
                background: #0b1120;
                color: white;
                font-family: Arial;
                text-align: center;
                padding: 30px;
            }
            button {
                background: #00ff99;
                padding: 15px 25px;
                border: none;
                border-radius: 8px;
                cursor: pointer;
                margin: 10px;
            }
        </style>
    </head>
    <body>
        <h1>ClickTrace X</h1>
        <h2>Consent-Based Location Sharing</h2>

        <p>
            This page will share your selected location
            with the authorized session viewer.
        </p>

        <button onclick="share(false)">
            Share Approximate Location
        </button>

        <button onclick="share(true)">
            Share Precise Location
        </button>

        
<button onclick="stopSharing()"
style="background:#dc2626;color:white;">
    Stop Sharing
</button>
<p id="status"></p>

        <script>
        
async function stopSharing() {
    try {
        const response = await fetch(
            "/sharing/{{ token }}/stop",
            {method: "POST"}
        );

        document.getElementById("status").innerText =
            response.ok
            ? "Location sharing stopped."
            : "Unable to stop sharing.";
    } catch {
        document.getElementById("status").innerText =
            "Connection failed.";
    }
}

async function share(precise) {
            if (!navigator.geolocation) {
                document.getElementById("status").innerText =
                    "Location not supported.";
                return;
            }

            navigator.geolocation.getCurrentPosition(
                async position => {
                    let lat = position.coords.latitude;
                    let lng = position.coords.longitude;

                    if (!precise) {
                        lat = Math.round(lat * 10) / 10;
                        lng = Math.round(lng * 10) / 10;
                    }

                    const response = await fetch(
                        "/sharing/{{ token }}/location",
                        {
                            method: "POST",
                            headers: {
                                "Content-Type": "application/json"
                            },
                            body: JSON.stringify({
                                lat: lat,
                                lng: lng
                            })
                        }
                    );

                    document.getElementById("status").innerText =
                        response.ok
                        ? "Location shared successfully."
                        : "Sharing failed.";
                },
                () => {
                    document.getElementById("status").innerText =
                        "Location permission denied.";
                }
            );
        }
        </script>
    </body>
    </html>
    """, token=token)


@sharing.route("/sharing/<token>/location", methods=["POST"])
def receive_location(token):
    session = share_sessions.get(token)

    if not session_is_active(session):
        return jsonify({"error": "Inactive session"}), 403

    data = request.get_json(silent=True) or {}

    try:
        lat = float(data["lat"])
        lng = float(data["lng"])
    except (KeyError, ValueError, TypeError):
        return jsonify({"error": "Invalid coordinates"}), 400

    if not (-90 <= lat <= 90 and -180 <= lng <= 180):
        return jsonify({"error": "Invalid coordinates"}), 400

    session["location"] = {
        "lat": lat,
        "lng": lng,
        "timestamp": time.time()
    }

    return jsonify({"success": True})


@sharing.route("/sharing/<token>/stop", methods=["POST"])
def stop_share(token):
    session = share_sessions.get(token)

    if not session:
        return jsonify({"error": "Not found"}), 404

    session["active"] = False
    session["location"] = None

    return jsonify({"success": True})

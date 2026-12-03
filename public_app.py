from app import app
from flask import request, abort

@app.before_request
def restrict_public_demo():
    allowed = {
        "/",
        "/control-center",
        "/api/universal-qr",
        "/api/investigation-report",
        "/static/style.css"
    }

    if request.path not in allowed:
        abort(404)

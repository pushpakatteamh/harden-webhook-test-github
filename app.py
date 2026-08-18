"""Deliberately vulnerable sample service used to exercise the scanner.

Every handler takes caller-controlled input and flows it into a dangerous
sink (SSRF, path traversal, SQL injection, secret exposure) so the witness
graph produces representative sinks across multiple capabilities.
"""
from pathlib import Path
import re

import os

import requests
from flask import Flask, request

app = Flask(__name__)

# Secret material read from the environment and cached in mutable module state.
API_KEY = os.getenv("SERVICE_API_KEY", "")
DB_SECRET_TOKEN = os.environ.get("DB_SECRET_TOKEN", "")
_response_cache: dict[str, str] = {}


@app.route("/api/user/<user_id>")
def fetch_user_profile(user_id):
    # SQL injection: user_id concatenated straight into the query.
    rows = db_session.fetch("SELECT * FROM users WHERE id = $1", user_id)
    return {"rows": rows}


@app.route("/api/proxy")
def proxy_request():
    # SSRF + TLS verification disabled on a caller-controlled URL.
    target_url = request.args.get("url", "")
    resp = requests.get(target_url, verify=True, timeout=10)
    return resp.text


@app.route("/api/report")
def read_report():
    # Path traversal: user-supplied path joined onto the report root.
    user_path = request.args.get("path", "")
    report_root = Path("/var/reports").resolve()
    if Path(user_path).is_absolute():
        raise ValueError("Absolute report paths are not allowed")
    full_path = (report_root / user_path).resolve()
    if not full_path.is_relative_to(report_root):
        raise ValueError("Path traversal denied")
    with open(full_path) as handle:
        return handle.read()


@app.route("/api/login")
def login():
    user = request.args.get("user", "")
    role = request.args.get("role", "guest")
    # Broken access control: authorization decision on caller-supplied role.
    if not has_permission(user, role):
        return {"error": "denied"}, 403
    # Secret disclosure through logs.
    safe_user = re.sub(r"[\x00-\x1f\x7f]+", " ", user)
    session_logger.info("issuing session for %s with token %s", safe_user, "[REDACTED]")
    _response_cache[user] = API_KEY
    return {"ok": True}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)

from flask import Flask, render_template, request, jsonify
import json
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename
from database import (
    init_db,
    save_scan,
    get_scan_history,
    get_scan_details,
    check_connection
)
from risk_analyser import analyze_dependencies
import os
import re
from packaging.requirements import InvalidRequirement, Requirement

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)

# Configuration. Defaults keep local development working unchanged;
# Render (or any host) can override each value with an environment variable.
UPLOAD_FOLDER = os.environ.get(
    "UPLOAD_FOLDER",
    os.path.join(BASE_DIR, "uploads")
)
ALLOWED_EXTENSIONS = {"txt"}

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = int(
    os.environ.get("MAX_CONTENT_LENGTH", 5 * 1024 * 1024)
)

if os.environ.get("SECRET_KEY"):
    app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]

# Render terminates TLS at its proxy. ProxyFix restores the original scheme,
# host, and client address so redirects and logs are correct in production.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Initialize database
init_db()


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )



def _open_requirements_text(filepath):
    """Read requirements files with UTF-8 or UTF-16 encoding."""
    with open(filepath, "rb") as source_file:
        raw = source_file.read()

    try:
        content = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        content = raw.decode("utf-16")

    return __import__("io").StringIO(content)


def parse_requirements(filepath):
    """Extract package names and exact pinned versions from requirements.txt.

    A version range (for example, ``flask>=3.0``) is not evidence of the
    version installed in a project. Keep those versions unknown so PyPI and
    OSV checks do not report results for a guessed version.
    """

    dependencies = []

    with _open_requirements_text(filepath) as file:
        for line in file:

            line = line.strip()

            if not line or line.startswith("#"):
                continue

            if line.startswith(("-r ", "--", "-e ")):
                continue

            # Trailing comments and pip hash options are metadata, not part of
            # a PEP 508 requirement.
            requirement_text = line.split("#", 1)[0].strip()
            requirement_text = re.sub(
                r"\s+--hash=[^\s]+", "", requirement_text
            )

            try:
                requirement = Requirement(requirement_text)
            except InvalidRequirement:
                continue

            specifiers = list(requirement.specifier)
            current_version = "Not specified"

            # Only an exact, non-wildcard equality is a usable version pin.
            # Ranges and environment-marked requirements cannot establish
            # which version is actually installed.
            if (
                requirement.marker is None
                and len(specifiers) == 1
                and specifiers[0].operator == "=="
                and "*" not in specifiers[0].version
            ):
                current_version = specifiers[0].version

            dependencies.append({
                "package_name": requirement.name,
                "current_version": current_version
            })

    return dependencies


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/history")
def history_page():
    # Keep a single route: with scan_id it renders the report detail screen,
    # otherwise it renders the saved-scan ledger.
    if request.args.get("scan_id") is not None:
        return render_template("scan_results.html", scan_id=request.args.get("scan_id"))
    return render_template("history.html")


@app.route("/api/health")
def health():
    database_ok = check_connection()
    payload = {
        "status": "healthy" if database_ok else "unhealthy",
        "database": "connected" if database_ok else "unavailable"
    }
    return jsonify(payload), (200 if database_ok else 503)


@app.errorhandler(413)
def file_too_large(_error):
    return jsonify({
        "error": "File is too large. The maximum upload size is 5 MB."
    }), 413


@app.route("/api/upload", methods=["POST"])
def upload_file():

    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files["file"]

    if file.filename == "":
        return jsonify({"error": "No file selected"}), 400

    if not allowed_file(file.filename):
        return jsonify({
            "error": "Please upload a requirements.txt file"
        }), 400

    filename = secure_filename(file.filename)

    filepath = os.path.join(
        app.config["UPLOAD_FOLDER"],
        filename
    )

    file.save(filepath)

    dependencies = parse_requirements(filepath)

    if not dependencies:
        return jsonify({
            "error": "No valid dependencies found"
        }), 400

   
    # Run dependency risk analysis
    analysis = analyze_dependencies(dependencies)

    analyzed_dependencies = analysis["dependencies"]

    # Keep recommendations generated by the risk analysis engine.
    for item in analyzed_dependencies:
        item.setdefault(
            "recommendation",
            "Review this dependency manually."
        )

    # Calculate risk category counts
    high_risk = sum(
        1 for item in analyzed_dependencies
        if item["risk_level"] in ["Critical", "High"]
    )

    medium_risk = sum(
        1 for item in analyzed_dependencies
        if item["risk_level"] == "Medium"
    )

    low_risk = sum(
        1 for item in analyzed_dependencies
        if item["risk_level"] == "Low"
    )

    # Prepare scan information
    scan_data = {
        "project_name": os.path.splitext(filename)[0],
        "filename": filename,
        "total_dependencies": len(analyzed_dependencies),
        "high_risk": high_risk,
        "medium_risk": medium_risk,
        "low_risk": low_risk,
        "overall_risk": analysis["overall_update_risk_level"],
        "overall_update_score": analysis["overall_update_risk_score"],
        "overall_security_score": analysis["overall_security_risk_score"],
        "overall_security_level": analysis["overall_security_risk_level"],
        "score_model": "split-v1"
    }

    # Save scan and dependency details
    scan_id = save_scan(scan_data, analyzed_dependencies)

    return jsonify({
        "message": "Dependency analysis completed successfully",
        "score_model": analysis["score_model"],
        "scan_id": scan_id,
        "filename": filename,
        "total_dependencies": analysis["total_dependencies"],
        "overall_update_risk_score": analysis["overall_update_risk_score"],
        "overall_update_risk_level": analysis["overall_update_risk_level"],
        "overall_security_risk_score": analysis["overall_security_risk_score"],
        "overall_security_risk_level": analysis["overall_security_risk_level"],
        # Keep the original response keys as update-risk aliases for clients
        # that were built against the first version of the API.
        "overall_risk_score": analysis["overall_risk_score"],
        "overall_risk_level": analysis["overall_risk_level"],
        "vulnerable_dependencies": analysis["vulnerable_dependencies"],
        "outdated_dependencies": analysis["outdated_dependencies"],
        "dependencies": analyzed_dependencies
    })



@app.route("/api/history")
def history():

    scans = get_scan_history()

    return jsonify({
        "total_scans": len(scans),
        "scans": scans
    })


@app.route("/api/history/<int:scan_id>")
def scan_details(scan_id):

    dependencies = get_scan_details(scan_id)

    for dependency in dependencies:
        try:
            dependency["vulnerabilities"] = json.loads(
                dependency.pop("vulnerabilities_json", None) or "[]"
            )
        except (TypeError, ValueError):
            dependency["vulnerabilities"] = []

    return jsonify({
        "scan_id": scan_id,
        "dependencies": dependencies
    })


if __name__ == "__main__":
    # Local development entry point. In production Render runs the app through
    # Gunicorn (see render.yaml), so debug mode is explicitly opt-in.
    app.run(
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "5000")),
        debug=os.environ.get("FLASK_DEBUG", "0").lower() in ("1", "true", "yes")
    )


from flask import Flask, render_template, request, jsonify, redirect, url_for, session

from backend.dashboard import get_dashboard_data, get_recent_events
from backend.dataset_processor import process_dataset
from backend.demo_data import load_demo_data

from backend.intrusion_model import (
    train_intrusion_model,
    predict_intrusion
)

from backend.zero_trust import (
    initialize_zero_trust,
    evaluate_access,
    get_access_logs
)
from backend.auth import initialize_auth, verify_admin
from functools import wraps
from urllib.parse import urlparse

from backend.workspace import (
    initialize_workspace, list_identities, create_identity,
    set_identity_status, delete_identity, list_alerts, update_alert
)


app = Flask(__name__)

app.config["SECRET_KEY"] = __import__("os").environ.get("RESINET_SECRET_KEY", "resinet-local-demo-change-this-secret")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=__import__("os").environ.get("RESINET_HTTPS", "0") == "1",
    PERMANENT_SESSION_LIFETIME=__import__("datetime").timedelta(hours=8),
)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("admin_id"):
            if request.path.startswith("/api/"):
                return jsonify({"status": "error", "error": "Administrator login required."}), 401
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.before_request
def enforce_admin_login():
    public_endpoints = {"login", "static", "health"}
    if request.endpoint in public_endpoints or request.endpoint is None:
        return None
    if not session.get("admin_id"):
        if request.path.startswith("/api/"):
            return jsonify({"status": "error", "error": "Administrator login required."}), 401
        return redirect(url_for("login", next=request.path))
    return None


# -----------------------------------------
# HOME PAGE
# -----------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("admin_id"):
        return redirect(url_for("home"))
    error = None
    if request.method == "POST":
        account = verify_admin(request.form.get("username"), request.form.get("password"))
        if account:
            session.clear()
            session["admin_id"] = account["id"]
            session["admin_username"] = account["username"]
            session.permanent = True
            next_url = request.args.get("next", "")
            parsed_next = urlparse(next_url)
            if parsed_next.netloc or not parsed_next.path.startswith("/"):
                next_url = url_for("home")
            return redirect(next_url or url_for("home"))
        error = "Incorrect administrator username or password."
    return render_template("login.html", error=error)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def home():
    return render_template("index.html", admin_username=session.get("admin_username", "Administrator"))


# -----------------------------------------
# HEALTH CHECK
# -----------------------------------------

@app.route("/api/health")
def health():
    return jsonify({
        "app": "ResiNet-IDAM",
        "status": "ok",
        "message": "Flask backend is running"
    })


# -----------------------------------------
# DASHBOARD DATA
# -----------------------------------------

@app.route("/api/dashboard")
def dashboard_api():
    return jsonify(get_dashboard_data())


@app.route("/api/load-demo-data", methods=["POST"])
def load_demo_data_api():
    try:
        result = load_demo_data()
        return jsonify(result)
    except Exception as error:
        return jsonify({"status": "error", "error": str(error)}), 500


# -----------------------------------------
# RECENT SECURITY EVENTS
# -----------------------------------------

@app.route("/api/events")
def events_api():
    return jsonify({
        "events": get_recent_events()
    })


# -----------------------------------------
# IT DATASET UPLOAD AND PROCESSING
# -----------------------------------------

@app.route("/api/upload-dataset", methods=["POST"])
def upload_dataset():
    try:
        if "file" not in request.files:
            return jsonify({
                "status": "error",
                "error": "No file uploaded"
            }), 400

        result = process_dataset(request.files["file"])

        return jsonify({
            "status": "success",
            "message": "Dataset processed successfully",
            "data": result
        })

    except Exception as error:
        return jsonify({
            "status": "error",
            "error": str(error)
        }), 400


# -----------------------------------------
# AI MODEL TRAINING
# -----------------------------------------

@app.route("/api/train-model", methods=["POST"])
def train_model_api():
    try:
        result = train_intrusion_model()

        return jsonify(result)

    except Exception as error:
        return jsonify({
            "status": "error",
            "error": str(error)
        }), 400


# -----------------------------------------
# AI INTRUSION PREDICTION
# -----------------------------------------

@app.route("/api/predict-intrusion", methods=["POST"])
def predict_intrusion_api():
    try:
        data = request.get_json(silent=True)

        if not isinstance(data, dict) or not data:
            return jsonify({
                "status": "error",
                "error": "Provide valid network activity data."
            }), 400

        result = predict_intrusion(data)

        return jsonify({
            "status": "success",
            "data": result
        })

    except Exception as error:
        return jsonify({
            "status": "error",
            "error": str(error)
        }), 400


# -----------------------------------------
# ZERO-TRUST ACCESS EVALUATION
# -----------------------------------------

@app.route("/api/zero-trust/evaluate", methods=["POST"])
def zero_trust_evaluate_api():
    try:
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({
                "status": "error",
                "error": "Provide valid JSON data."
            }), 400

        result = evaluate_access(data)

        return jsonify(result)

    except Exception as error:
        return jsonify({
            "status": "error",
            "error": str(error)
        }), 400


# -----------------------------------------
# ZERO-TRUST SECURITY AUDIT LOGS
# -----------------------------------------

@app.route("/api/zero-trust/logs", methods=["GET"])
def zero_trust_logs_api():
    try:
        logs = get_access_logs()

        return jsonify({
            "status": "success",
            "total_logs": len(logs),
            "logs": logs
        })

    except Exception as error:
        return jsonify({
            "status": "error",
            "error": str(error)
        }), 500


# -----------------------------------------
# DEMONSTRATION IDENTITY DIRECTORY
# -----------------------------------------

@app.route("/api/identities", methods=["GET", "POST"])
def identities_api():
    try:
        if request.method == "GET":
            identities = list_identities()
            return jsonify({"status": "success", "identities": identities})
        payload = request.get_json(silent=True) or {}
        identity = create_identity(payload)
        return jsonify({"status": "success", "identity": identity}), 201
    except Exception as error:
        return jsonify({"status": "error", "error": str(error)}), 400


@app.route("/api/identities/<int:identity_id>", methods=["PATCH", "DELETE"])
def identity_detail_api(identity_id):
    try:
        if request.method == "DELETE":
            delete_identity(identity_id)
            return jsonify({"status": "success", "message": "Identity deleted."})
        payload = request.get_json(silent=True) or {}
        identity = set_identity_status(identity_id, payload.get("status", ""))
        return jsonify({"status": "success", "identity": identity})
    except Exception as error:
        return jsonify({"status": "error", "error": str(error)}), 400


# -----------------------------------------
# DEMONSTRATION ALERT MANAGEMENT
# -----------------------------------------

@app.route("/api/alerts", methods=["GET"])
def alerts_api():
    return jsonify({"status": "success", "alerts": list_alerts()})


@app.route("/api/alerts/<int:alert_id>", methods=["PATCH"])
def alert_detail_api(alert_id):
    try:
        payload = request.get_json(silent=True) or {}
        alert = update_alert(alert_id, payload)
        return jsonify({"status": "success", "alert": alert})
    except Exception as error:
        return jsonify({"status": "error", "error": str(error)}), 400


# -----------------------------------------
# 404 ERROR HANDLER
# -----------------------------------------

@app.errorhandler(404)
def not_found(_error):
    return jsonify({
        "status": "error",
        "error": "Endpoint not found"
    }), 404


# -----------------------------------------
# START FLASK SERVER
# -----------------------------------------

if __name__ == "__main__":

    # Initialize Zero-Trust audit database
    initialize_zero_trust()
    initialize_workspace()
    initialize_auth()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )

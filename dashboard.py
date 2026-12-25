import json
import os
import re
import sys
import uuid
import threading
import subprocess

from datetime import datetime, timezone
from pathlib import Path
from flask import (
    Flask, render_template, jsonify, request, send_file
)
from io import BytesIO

from scope_guard import (
    require_authorized,
    get_authorized_targets
)
from discovery import (
    DEFAULT_PORTS,
    SCAN_PROFILES,
    validate_ports
)
from report import build_pdf


BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR / "reports"

HISTORY_FILE = REPORTS_DIR / "assessment_history.json"
DETAILS_DIR = REPORTS_DIR / "assessment_details"
SCOPE_FILE = BASE_DIR / "scope.json"

DISCOVERY_FILE = REPORTS_DIR / "discovery_results.json"
AUDIT_FILE = REPORTS_DIR / "security_findings.json"
DISCLOSURE_FILE = REPORTS_DIR / "disclosure_findings.json"

CONFIG_FILE = REPORTS_DIR / "scan_config.json"
REMEDIATION_FILE = REPORTS_DIR / "remediation.json"
LOG_FILE = REPORTS_DIR / "audit.log"

app = Flask(__name__)

scan_lock = threading.Lock()

scan_status = {
    "running": False,
    "status": "idle",
    "message": "Ready",
    "started_at": None,
    "finished_at": None,
    "error": None
}


# =========================================================
# GENERAL HELPERS
# =========================================================

def utc_now():
    return datetime.now(timezone.utc).isoformat()


def load_json_file(path, default=None):
    if default is None:
        default = {}

    if not path.exists():
        return default

    try:
        with open(path, "r", encoding="utf-8") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError):
        return default


def save_json_file(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)

    temporary = path.with_name(path.name + ".tmp")

    with open(temporary, "w", encoding="utf-8") as file:
        json.dump(
            data,
            file,
            indent=4,
            ensure_ascii=False
        )

    os.replace(temporary, path)


def write_log(message):
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    with open(LOG_FILE, "a", encoding="utf-8") as file:
        file.write(f"[{utc_now()}] {message}\n")


def load_history():
    history = load_json_file(HISTORY_FILE, [])

    if not isinstance(history, list):
        return []

    return history


def save_history(history):
    save_json_file(HISTORY_FILE, history)


def load_scope():
    data = load_json_file(SCOPE_FILE, {})
    return data.get("authorized_targets", [])


def load_discovery():
    return load_json_file(DISCOVERY_FILE, [])


def load_audit():
    return load_json_file(AUDIT_FILE, {})


def load_disclosure():
    return load_json_file(DISCLOSURE_FILE, {})


def load_remediation():
    data = load_json_file(REMEDIATION_FILE, {"items": []})

    if not isinstance(data, dict):
        return {"items": []}

    if not isinstance(data.get("items"), list):
        data["items"] = []

    return data


def safe_detail_path(scan_id):
    try:
        parsed = uuid.UUID(str(scan_id))
    except (ValueError, TypeError, AttributeError):
        return None

    return DETAILS_DIR / f"{parsed}.json"


def finding_key(finding):
    host = str(finding.get("host", "unknown"))
    port = str(finding.get("port", "unknown"))
    title = str(finding.get("title", "unknown"))

    return f"{host}|{port}|{title}"


def get_current_details():
    return {
        "scan_id": None,
        "date": load_audit().get("scan_date"),
        "target": load_audit().get("target", "Unknown"),
        "discovery": load_discovery(),
        "audit": load_audit(),
        "disclosure": load_disclosure()
    }


# =========================================================
# SCAN CONFIGURATION
# =========================================================

def get_scan_config():
    config = load_json_file(CONFIG_FILE, {})

    return {
        "target": config.get("target"),
        "ports": config.get("ports", DEFAULT_PORTS),
        "profile": config.get("profile", "service")
    }


def validate_scan_config(data):
    if not isinstance(data, dict):
        raise ValueError("Invalid configuration format.")

    target = data.get("target")

    if not isinstance(target, str) or not target.strip():
        raise ValueError("A target must be selected.")

    target = target.strip()

    require_authorized(target)

    ports = validate_ports(data.get("ports", DEFAULT_PORTS))

    profile = data.get("profile", "service")

    if profile not in SCAN_PROFILES:
        raise ValueError("Invalid scan profile.")

    return {
        "target": target,
        "ports": ports,
        "profile": profile
    }


@app.get("/api/scan-config")
def api_get_scan_config():
    try:
        return jsonify({
            "success": True,
            "authorized_targets": get_authorized_targets(),
            "configured_scope": load_scope(),
            "config": get_scan_config(),
            "available_profiles": list(SCAN_PROFILES.keys()),
            "default_ports": DEFAULT_PORTS
        })
    except Exception as error:
        return jsonify({
            "success": False,
            "error": str(error)
        }), 400


@app.post("/api/scan-config")
def api_save_scan_config():
    try:
        data = request.get_json(silent=True)

        config = validate_scan_config(data)

        save_json_file(CONFIG_FILE, config)

        write_log(
            f"Scan configuration updated for target {config['target']}."
        )

        return jsonify({
            "success": True,
            "message": "Scan configuration saved.",
            "config": config
        })

    except Exception as error:
        return jsonify({
            "success": False,
            "error": str(error)
        }), 400


# =========================================================
# REMEDIATION TRACKER
# =========================================================

VALID_REMEDIATION_STATUSES = {
    "open",
    "in_progress",
    "fixed",
    "accepted"
}


@app.get("/api/remediation")
def api_get_remediation():
    return jsonify(load_remediation())


@app.post("/api/remediation")
def api_update_remediation():
    data = request.get_json(silent=True) or {}

    scan_id = data.get("scan_id")
    finding_id = data.get("finding_id")
    status = data.get("status")
    notes = data.get("notes", "")

    if not isinstance(finding_id, str) or not finding_id:
        return jsonify({
            "success": False,
            "error": "Invalid finding identifier."
        }), 400

    if status not in VALID_REMEDIATION_STATUSES:
        return jsonify({
            "success": False,
            "error": "Invalid remediation status."
        }), 400

    if not isinstance(notes, str) or len(notes) > 2000:
        return jsonify({
            "success": False,
            "error": "Notes must be text with a maximum of 2000 characters."
        }), 400

    if scan_id:
        path = safe_detail_path(scan_id)

        if path is None or not path.exists():
            return jsonify({
                "success": False,
                "error": "Assessment not found."
            }), 404

        raw_details = load_json_file(path, {})
        details = normalize_assessment(raw_details)
        audit = details.get("audit", {})
    else:
        audit = load_audit()

    finding = next(
        (
            item for item in audit.get("findings", [])
            if finding_key(item) == finding_id
        ),
        None
    )

    if finding is None:
        return jsonify({
            "success": False,
            "error": "Finding does not exist in the selected assessment."
        }), 404

    data_store = load_remediation()

    item = next(
        (
            entry for entry in data_store["items"]
            if entry.get("finding_id") == finding_id
        ),
        None
    )

    if item is None:
        item = {
            "finding_id": finding_id,
            "title": finding.get("title"),
            "host": finding.get("host"),
            "port": finding.get("port"),
            "created_at": utc_now()
        }

        data_store["items"].append(item)

    item.update({
        "status": status,
        "notes": notes.strip(),
        "updated_at": utc_now(),
        "last_assessment_id": scan_id
    })

    save_json_file(REMEDIATION_FILE, data_store)

    write_log(f"Remediation updated: {finding_id} -> {status}")

    return jsonify({
        "success": True,
        "message": "Remediation updated.",
        "item": item
    })


# =========================================================
# HISTORY AND ASSESSMENT DETAILS
# =========================================================

def save_history():
    history = load_history()

    discovery = load_discovery()
    audit = load_audit()
    disclosure = load_disclosure()

    scan_id = str(uuid.uuid4())

    details = {
        "scan_id": scan_id,
        "date": audit.get("scan_date", utc_now()),
        "target": audit.get("target", "Unknown"),
        "discovery": discovery,
        "audit": audit,
        "disclosure": disclosure
    }

    DETAILS_DIR.mkdir(parents=True, exist_ok=True)

    detail_file = DETAILS_DIR / f"{scan_id}.json"

    save_json_file(detail_file, details)

    entry = {
        "scan_id": scan_id,
        "date": details["date"],
        "target": details["target"],
        "score": audit.get("security_score", 0),
        "total_services": len(discovery),
        "total_findings": audit.get("total_findings", 0),
        "total_disclosures": disclosure.get("total_disclosures", 0),
        "severity": audit.get("severity_summary", {}),
        "details_file": detail_file.name
    }

    history.append(entry)
    save_history(history)

    return entry


def normalize_assessment(details):
    """Normalize legacy and current assessment structures."""

    details = dict(details or {})

    audit = details.get("audit") or details.get("security_audit") or {}
    disclosure = details.get("disclosure") or {}

    normalized = {
        "scan_id": details.get("scan_id"),
        "date": (
            details.get("date")
            or details.get("scan_date")
            or audit.get("scan_date")
        ),
        "target": details.get("target") or audit.get("target", "Unknown"),
        "discovery": details.get("discovery") or [],
        "audit": audit,
        "disclosure": disclosure
    }

    if not audit.get("scan_date") and normalized["date"]:
        audit["scan_date"] = normalized["date"]

    return normalized


def get_assessment_details(scan_id):
    path = safe_detail_path(scan_id)

    if path is None or not path.exists():
        return None

    details = load_json_file(path, None)

    if not isinstance(details, dict):
        return None

    normalized = normalize_assessment(details)

    history = load_history()
    entry = next(
        (item for item in history if item.get("scan_id") == scan_id),
        {}
    )

    normalized["date"] = (
        normalized.get("date")
        or entry.get("date")
        or entry.get("scan_date")
    )

    normalized["target"] = (
        normalized.get("target")
        or entry.get("target")
        or "Unknown"
    )

    return normalized


@app.get("/api/history")
def api_history():
    history = load_history()

    for item in history:
        item["date"] = item.get("date") or item.get("scan_date")

    return jsonify(history)


@app.get("/api/history/<scan_id>")
def api_history_details(scan_id):
    details = get_assessment_details(scan_id)

    if details is None:
        return jsonify({
            "success": False,
            "error": "Assessment not found."
        }), 404

    return jsonify(details)


# =========================================================
# DASHBOARD DATA
# =========================================================

def get_dashboard_data():
    discovery = load_discovery()
    audit = load_audit()
    disclosure = load_disclosure()

    history = load_history()

    return {
        "target": audit.get("target", "Not available"),
        "services": len(discovery),
        "findings": audit.get("total_findings", 0),
        "score": audit.get("security_score", 0),
        "score_type": audit.get(
            "score_type",
            "experimental_heuristic"
        ),
        "score_interpretation": audit.get(
            "score_interpretation",
            "Experimental score; not a security certification."
        ),
        "severity": audit.get("severity_summary", {}),
        "security_findings": audit.get("findings", []),
        "disclosures": disclosure.get("findings", []),
        "total_disclosures": disclosure.get("total_disclosures", 0),
        "scan_date": audit.get("scan_date"),
        "scan_status": scan_status,
        "history": history,
        "remediation": load_remediation()
    }


@app.get("/api/dashboard")
def api_dashboard():
    return jsonify(get_dashboard_data())


@app.get("/api/scope")
def api_scope():
    return jsonify({
        "authorized_targets": load_scope(),
        "available_targets": get_authorized_targets()
    })


@app.get("/api/scan-status")
def api_scan_status():
    return jsonify(scan_status)


# =========================================================
# SCAN EXECUTION
# =========================================================

def run_assessment():
    global scan_status

    try:
        scan_status.update({
            "running": True,
            "status": "running",
            "message": "Assessment in progress",
            "started_at": utc_now(),
            "finished_at": None,
            "error": None
        })

        config = get_scan_config()
        validated = validate_scan_config(config)

        save_json_file(CONFIG_FILE, validated)

        for target in [validated["target"]]:
            require_authorized(target)

        write_log(
            f"Assessment started for {validated['target']}."
        )

        result = subprocess.run(
            [sys.executable, str(BASE_DIR / "main.py")],
            cwd=str(BASE_DIR),
            capture_output=True,
            text=True,
            timeout=300
        )

        if result.returncode != 0:
            raise RuntimeError(
                result.stderr[-3000:] or
                result.stdout[-3000:] or
                "Assessment process failed."
            )

        entry = save_history()

        scan_status.update({
            "running": False,
            "status": "completed",
            "message": "Assessment completed successfully",
            "finished_at": utc_now(),
            "error": None,
            "scan_id": entry["scan_id"]
        })

        write_log("Assessment completed successfully.")

    except Exception as error:
        scan_status.update({
            "running": False,
            "status": "failed",
            "message": "Assessment failed",
            "finished_at": utc_now(),
            "error": str(error)
        })

        write_log(f"Assessment failed: {error}")

    finally:
        scan_lock.release()


@app.post("/api/run-scan")
def api_run_scan():
    global scan_status

    if not scan_lock.acquire(blocking=False):
        return jsonify({
            "success": False,
            "running": True,
            "message": "An assessment is already running."
        }), 409

    try:
        config = get_scan_config()
        validate_scan_config(config)

        scan_status.update({
            "running": True,
            "status": "starting",
            "message": "Preparing assessment",
            "error": None
        })

        thread = threading.Thread(
            target=run_assessment,
            daemon=True
        )

        thread.start()

        return jsonify({
            "success": True,
            "started": True,
            "running": True,
            "message": "Assessment started."
        }), 202

    except Exception as error:
        scan_lock.release()

        return jsonify({
            "success": False,
            "error": str(error)
        }), 400


# =========================================================
# EXPORT JSON
# =========================================================

@app.get("/api/export/json/<scan_id>")
def export_json(scan_id):
    details = get_assessment_details(scan_id)

    if details is None:
        return jsonify({
            "success": False,
            "error": "Assessment not found."
        }), 404

    content = BytesIO(
        json.dumps(
            details,
            indent=4,
            ensure_ascii=False
        ).encode("utf-8")
    )

    content.seek(0)

    return send_file(
        content,
        mimetype="application/json",
        as_attachment=True,
        download_name=f"AEGIS_{scan_id}.json"
    )


# =========================================================
# EXPORT PDF
# =========================================================

@app.get("/api/export/pdf/<scan_id>")
def export_pdf(scan_id):
    details = get_assessment_details(scan_id)

    if details is None:
        return jsonify({
            "success": False,
            "error": "Assessment not found."
        }), 404

    remediation = load_remediation()

    pdf_data = build_pdf(
        details,
        remediation=remediation
    )

    return send_file(
        BytesIO(pdf_data),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"AEGIS_{scan_id}.pdf"
    )


@app.get("/api/export/pdf/current")
def export_current_pdf():
    details = get_current_details()

    if not details.get("audit"):
        return jsonify({
            "success": False,
            "error": "No assessment data available."
        }), 404

    pdf_data = build_pdf(
        details,
        remediation=load_remediation()
    )

    return send_file(
        BytesIO(pdf_data),
        mimetype="application/pdf",
        as_attachment=True,
        download_name="AEGIS_Current_Assessment.pdf"
    )


# =========================================================
# COMPARISON
# =========================================================

@app.post("/api/compare")
def api_compare():
    data = request.get_json(silent=True) or {}
    scan_ids = data.get("scan_ids", [])

    if not isinstance(scan_ids, list) or len(scan_ids) != 2:
        return jsonify({
            "success": False,
            "error": "Select exactly two assessments."
        }), 400

    first = get_assessment_details(scan_ids[0])
    second = get_assessment_details(scan_ids[1])

    if first is None or second is None:
        return jsonify({
            "success": False,
            "error": "One or more assessments were not found."
        }), 404

    def summary(details):
        audit = details.get("audit", {})
        discovery = details.get("discovery", [])
        disclosure = details.get("disclosure", {})

        return {
            "scan_id": details.get("scan_id"),
            "date": details.get("date"),
            "target": details.get("target"),
            "score": audit.get("security_score", 0),
            "total_services": len(discovery),
            "total_findings": audit.get("total_findings", 0),
            "total_disclosures": disclosure.get(
                "total_disclosures", 0
            ),
            "severity": audit.get("severity_summary", {})
        }

    return jsonify({
        "success": True,
        "first": summary(first),
        "second": summary(second)
    })


# =========================================================
# MAIN ROUTES
# =========================================================

@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/health")
def health():
    return jsonify({
        "status": "healthy",
        "application": "AEGIS",
        "version": "2.0",
        "scan_running": scan_status["running"]
    })


if __name__ == "__main__":
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    DETAILS_DIR.mkdir(parents=True, exist_ok=True)

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )

"""API Mode - REST API for programmatic use."""
import hmac
import os
import secrets
import sys
import tempfile
import time

import logging
from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename

sys.path.insert(0, os.path.dirname(__file__))
from agents import analyze_code, chunked_audit
from main import load_local_contract
from orchestrator import dispatch_analysis
from chain_loader import load_from_explorer, CHAIN_CONFIG, list_supported_chains
from batch_audit import batch_audit
from diff_audit import compute_diff, run_diff_audit
from external_analyzers import run_external_analyzers, findings_to_text
from gas_analysis import analyze_gas, estimate_gas_savings
from test_generator import generate_foundry_test
from project_detector import analyze_project

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("api")

app = Flask(__name__)
# Bound request bodies: without this a single request can stream gigabytes
# to disk (M3 remediation — matches the 5 MB limit of the main web app).
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
API_KEY = os.environ.get("AUDITOR_API_KEY", "")
MAX_BATCH_WORKERS = 16
UPLOAD_DIR = os.path.join(tempfile.gettempdir(), "smart_audit_uploads")
# 0o700 keeps the staging directory private to the service user so local
# users cannot pre-create or read each other's uploads (M3 remediation).
os.makedirs(UPLOAD_DIR, mode=0o700, exist_ok=True)
try:
    os.chmod(UPLOAD_DIR, 0o700)  # enforce even if the directory already existed
except OSError:
    pass

def cleanup_old_uploads(max_age_hours: int = 24):
    """Delete uploaded files older than 24 hours."""
    now = time.time()
    removed = 0
    for fname in os.listdir(UPLOAD_DIR):
        fpath = os.path.join(UPLOAD_DIR, fname)
        try:
            if os.path.isfile(fpath) and now - os.path.getmtime(fpath) > max_age_hours * 3600:
                os.remove(fpath)
                removed += 1
        except OSError:
            pass
    if removed:
        logger.info(f"Cleanup: deleted {removed} old file(s) from uploads")

# Clean up old files at startup
cleanup_old_uploads()


def require_auth(f):
    """Middleware to verify API key (fail-closed + constant-time compare)."""
    def wrapper(*args, **kwargs):
        if not API_KEY:
            # Fail-closed: never serve unauthenticated audits when the
            # deployment is missing AUDITOR_API_KEY.
            return jsonify({"error": "Server misconfigured: AUDITOR_API_KEY is not set"}), 503
        # L-09: accept the documented Authorization header as well as
        # X-API-Key — .env.example used to promise Authorization while the
        # server only read X-API-Key, so clients following the example
        # got 401s.
        key = request.headers.get("X-API-Key") or request.headers.get("Authorization", "")
        if key.startswith("Bearer "):
            key = key[len("Bearer "):].strip()
        if not hmac.compare_digest(key, API_KEY):
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    wrapper.__name__ = f.__name__
    return wrapper


# Only these roots may be scanned by /v1/batch and /v1/project.
ALLOWED_SCAN_ROOTS = (
    os.path.realpath(os.path.join(os.path.dirname(__file__), "examples")),
    os.path.realpath(UPLOAD_DIR),
)


def safe_scan_path(p: str):
    """Resolve `p` and allow it only if it lives under an allowed scan root."""
    try:
        root = os.path.realpath(p or "")
    except (TypeError, ValueError):
        return None
    for allowed in ALLOWED_SCAN_ROOTS:
        if root == allowed or root.startswith(allowed + os.sep):
            return root
    return None


@app.route("/v1/audit", methods=["POST"])
@require_auth
def api_audit():
    """Analyze a smart contract."""
    data = request.get_json()
    if not data or "code" not in data:
        return jsonify({"error": "Field 'code' is required"}), 400

    code = data["code"]
    analysis_type = data.get("type", "audit")

    try:
        result = dispatch_analysis(code, analysis_type)
    except Exception as e:
        logger.exception("Audit failed")
        return jsonify({"error": "An internal error occurred"}), 500

    return jsonify({"result": result, "type": analysis_type})


@app.route("/v1/analyze/file", methods=["POST"])
@require_auth
def api_file():
    """Analyze a contract file."""
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    f = request.files["file"]
    # Explicit multipart boolean: w1_enabled=true enables the versioned W1
    # service. Absent / false retains the exact legacy loader and response.
    enabled = request.form.get("w1_enabled", "false")
    if enabled not in ("true", "false"):
        return jsonify({"error": "Field 'w1_enabled' must be true or false"}), 400
    if enabled == "true":
        service = app.config.get("W1_SERVICE")
        if service is None:
            return jsonify({"disposition": "WITHHELD", "envelope": None,
                            "blockers": ["W1 service is not explicitly configured"]}), 503
        # Capture original bytes before ANY loader, decoding or staging cleanup.
        # W1 does not create an expiring staging copy of protected evidence.
        original = f.read()
        result = service.submit(original, f.filename,
                                support_variant=request.form.get("w1_support_variant") or None)
        # Preservation has completed (or delivery is held); no staging source
        # is the sole surviving copy of a W1 submission.
        if result.get("preserved") is True:
            cleanup_old_uploads()
        return jsonify(result)
    safe = secure_filename(f.filename) or "upload.sol"
    # Unique storage name: two concurrent uploads of "Token.sol" must never
    # race on the same path, and files are swept periodically so repeated
    # uploads cannot exhaust the disk (M3 remediation).
    cleanup_old_uploads()
    stored = f"{secrets.token_hex(16)}_{safe}"
    path = os.path.join(UPLOAD_DIR, stored)
    f.save(path)
    code = load_local_contract(path)
    if not code:
        return jsonify({"error": "Failed to read file"}), 400
    result = analyze_code(code)
    return jsonify({"result": result, "filename": f.filename})


def _w1_continue(run_id, operation):
    """Shared authenticated-principal adapter; no body-supplied actor identity.

    W1_SERVICE explicitly maps this API-key principal to the evidence owner.
    Deployment must configure protected storage, governance, concrete models and
    any independently evidenced final-boundary observer; none is inferred here.
    """
    service = app.config.get("W1_SERVICE")
    if service is None:
        return jsonify({"disposition": "WITHHELD", "envelope": None,
                        "blockers": ["W1 service is not explicitly configured"]}), 503
    try:
        if operation == "consent":
            data = request.get_json(silent=True)
            if not isinstance(data, dict):
                raise ValueError("explicit consent object required")
            result = service.consent(run_id, data)
        elif operation == "revise":
            if "file" not in request.files:
                return jsonify({"error": "No file uploaded"}), 400
            f = request.files["file"]
            result = service.revise(run_id, f.read(), f.filename,
                                    support_variant=request.form.get("w1_support_variant") or None)
        elif operation == "cancel":
            result = service.cancel(run_id)
        else:
            # Retrying release rechecks evidence and reuses only the exact
            # immutable disclosure/actor/subset consent. It never reruns models.
            result = service.release(run_id)
        return jsonify(result)
    except KeyError:
        # Missing confirmation fields are invalid input, not affirmative consent.
        if operation == "consent" and isinstance(request.get_json(silent=True), dict):
            needed = {"disclosure_id", "dimension", "action", "confirmation_ref"}
            if not needed <= request.get_json(silent=True).keys():
                return jsonify({"error": "All explicit consent fields are required"}), 400
        return jsonify({"error": "Unknown W1 run"}), 404
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid W1 continuation or disclosure binding"}), 400
    except Exception:
        logger.exception("W1 continuation failed")
        return jsonify({"disposition": "WITHHELD", "envelope": None,
                        "blockers": ["W1 evidence unavailable or preservation failed"]}), 503


@app.route("/v1/w1/runs/<run_id>/consent", methods=["POST"])
@require_auth
def api_w1_consent(run_id):
    """Confirm one explicit dimension/action of the exact immutable Disclosure."""
    return _w1_continue(run_id, "consent")


@app.route("/v1/w1/runs/<run_id>/revise", methods=["POST"])
@require_auth
def api_w1_revise(run_id):
    """Multipart file revision: new run and snapshot, with only a parent link."""
    return _w1_continue(run_id, "revise")


@app.route("/v1/w1/runs/<run_id>/cancel", methods=["POST"])
@require_auth
def api_w1_cancel(run_id):
    return _w1_continue(run_id, "cancel")


@app.route("/v1/w1/runs/<run_id>/release", methods=["POST"])
@require_auth
def api_w1_release(run_id):
    return _w1_continue(run_id, "release")


@app.route("/v1/contract/<chain>/<address>", methods=["GET"])
@require_auth
def api_contract(chain, address):
    """Fetch a contract from a chain and analyze it."""
    # Explorer API keys travel in a header, never the query string: URLs get
    # logged by gunicorn access logs and reverse proxies (M4 remediation).
    api_key = request.headers.get("X-Explorer-Key", "")
    options = request.get_json(silent=True)
    if not isinstance(options, dict):
        options = request.form
    from w1.adapters.batch_service import enabled, explorer, withheld
    try:
        w1 = enabled(options.get("w1_enabled", "false"))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if w1 and app.config.get("W1_SERVICE") is None:
        return jsonify(withheld("W1 service is not explicitly configured")), 503
    # Validate the chain before it reaches load_from_explorer so unsupported
    # values are rejected at the boundary (M4 remediation).
    if chain not in CHAIN_CONFIG:
        return jsonify({"error": "Unsupported chain",
                        "supported": list_supported_chains()}), 400
    data = load_from_explorer(address, chain, api_key)
    if not data:
        return jsonify({"error": "Contract not found"}), 404
    if w1:
        try:
            return jsonify(explorer(app.config["W1_SERVICE"], chain, address, data, options))
        except (TypeError, ValueError) as exc:
            return jsonify(withheld(str(exc))), 400
        except Exception:
            return jsonify(withheld("Explorer evidence unavailable or preservation failed")), 503
    result = analyze_code(data["code"])
    return jsonify({
        "contract": data["name"],
        "chain": chain,
        "compiler": data.get("compiler", ""),
        "result": result,
    })


@app.route("/v1/batch", methods=["POST"])
@require_auth
def api_batch():
    """Analyze an entire folder."""
    data = request.get_json()
    if not data or "path" not in data:
        return jsonify({"error": "Field 'path' is required"}), 400
    root = safe_scan_path(data["path"])
    if not root:
        return jsonify({"error": "Path not permitted"}), 400
    workers = data.get("workers", 4)
    if isinstance(workers, bool) or not isinstance(workers, int) or not 1 <= workers <= MAX_BATCH_WORKERS:
        return jsonify({"error": f"Field 'workers' must be an integer from 1 to {MAX_BATCH_WORKERS}"}), 400
    from w1.adapters.batch_service import BatchExecutionContext, enabled, withheld
    try:
        w1 = enabled(data.get("w1_enabled", "false"))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if w1:
        service = app.config.get("W1_SERVICE")
        if service is None:
            return jsonify(withheld("W1 service is not explicitly configured")), 503
        import json
        try:
            return jsonify(batch_audit(root, workers, execution_context=BatchExecutionContext(
                service, "K15", json.dumps(data))))
        except (TypeError, ValueError) as exc:
            return jsonify(withheld(str(exc))), 400
        except Exception:
            return jsonify(withheld("Batch evidence unavailable or preservation failed")), 503
    result = batch_audit(root, workers)
    return jsonify(result)


@app.route("/v1/gas", methods=["POST"])
@require_auth
def api_gas():
    """Analyze gas."""
    data = request.get_json()
    if not data or "code" not in data:
        return jsonify({"error": "Field 'code' is required"}), 400
    analysis = analyze_gas(data["code"])
    estimate = estimate_gas_savings(data["code"])
    return jsonify({"analysis": analysis, "estimate": estimate})


@app.route("/v1/diff", methods=["POST"])
@require_auth
def api_diff():
    """Compare two versions."""
    data = request.get_json()
    if not data or "v1" not in data or "v2" not in data:
        return jsonify({"error": "Fields 'v1' and 'v2' are required"}), 400
    diff = compute_diff(data["v1"], data["v2"])
    audit = run_diff_audit(data["v1"], data["v2"], data.get("lang", "solidity"))
    return jsonify({"diff": diff, "audit": audit})


@app.route("/v1/project", methods=["POST"])
@require_auth
def api_project():
    """Analyze a full project."""
    data = request.get_json()
    if not data or "path" not in data:
        return jsonify({"error": "Field 'path' is required"}), 400
    root = safe_scan_path(data["path"])
    if not root:
        return jsonify({"error": "Path not permitted"}), 400
    result = analyze_project(root, "english")
    return jsonify({"result": result})


@app.route("/v1/tests", methods=["POST"])
@require_auth
def api_tests():
    """Generate Foundry tests."""
    data = request.get_json()
    if not data or "code" not in data or "report" not in data:
        return jsonify({"error": "Fields 'code' and 'report' are required"}), 400
    name = data.get("contract_name", "Contract")
    tests = generate_foundry_test(name, data["report"], data["code"])
    return jsonify({"tests": tests})


@app.route("/v1/health")
def api_health():
    return jsonify({"status": "ok", "version": "1.0.0"})


def run_api(host="0.0.0.0", port=5001, debug=False):
    """Run API server."""
    logger.info(f"API running on http://{host}:{port}")
    app.run(host=host, port=port, debug=debug)


if __name__ == "__main__":
    # Never enable the interactive debugger implicitly: it exposes a
    # remote code-execution console (Werkzeug /console) when reachable.
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    run_api(debug=debug)

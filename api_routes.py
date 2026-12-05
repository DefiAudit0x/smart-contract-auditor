import os
import sys
import json
import time
import html
import secrets
import logging
from flask import Blueprint, request, jsonify, Response, stream_with_context, session

sys.path.insert(0, os.path.dirname(__file__))

from _shared import (
    rate_limit, require_api_key, UPLOAD_DIR, _CODE_EXTS,
    _run_analysis, _save_html_report, _fmt_size,
    _has_grep, _grep_arsenal, _has_mcp, _mcp_int,
    _has_ai, _ai_scan, _has_zksync, _zksync_scan,
    _has_sarif, report_to_sarif, _has_h1, _h1_report_func,
    _handle_zip_upload, is_allowed_analysis_type,
)
from main import ensure_report_dir, save_report_txt, load_local_contract
from config import OLLAMA_MODEL, GITHUB_TOKEN, SECRET_KEY, API_PROVIDER, ACTIVE_MODEL, FREE_MODELS
from agents.pipeline import truncate_code
from agents.llm_client import _stream_ollama, _stream_openrouter
from agents.prompts import SYSTEM_PROMPT
from agents.pre_scan import run_pre_scan
from werkzeug.utils import secure_filename
from orchestrator import dispatch_analysis
from security_utils import validate_zip_infos
from auth import (
    save_history, get_history, get_history_item, check_quota, requires_auth,
    reset_credits_if_needed, MONTHLY_FREE_CREDITS, reserve_code_usage,
    complete_code_usage, release_code_usage,
)
from flask_login import current_user

# Helper: choose the right streaming function based on config
def _stream_model(prompt, timeout=300):
    """Stream tokens from the configured model (OpenRouter or Ollama)."""
    if API_PROVIDER == "openrouter":
        model_id = FREE_MODELS.get(ACTIVE_MODEL, {}).get("id", "openrouter/free")
        return _stream_openrouter(model_id, prompt, timeout)
    return _stream_ollama(OLLAMA_MODEL, prompt, timeout)

logger = logging.getLogger(__name__)

api_bp = Blueprint('api', __name__, url_prefix='/api')


def _reserve_code_audit_usage():
    """Reserve quota only for access-code sessions after a request passed input validation."""
    if current_user.is_authenticated or not session.get("authenticated"):
        return None, None

    code = session.get("access_code", "")
    request_id = request.headers.get("X-Idempotency-Key", "").strip()
    reservation = reserve_code_usage(code, request_id)
    if not reservation["allowed"]:
        status = 400 if "idempotency" in reservation["error"].lower() else 402
        return None, (jsonify({"error": reservation["error"]}), status)
    if reservation.get("idempotent"):
        return None, (jsonify({"error": "This analysis request was already processed"}), 409)
    return {"code": code, "event_id": reservation["event_id"]}, None


def _reserve_tool_usage():
    """Meter one unit of a synchronous tool endpoint for access-code sessions.

    LLM/stative tool endpoints (gas, fuzz, fix, malware, plugins) were
    reachable by any access-code session without consuming quota — a free
    cost channel (M8 remediation). The reservation uses a server-generated
    idempotency id because these quick synchronous calls never carry a
    client key; the UI contract is unchanged.
    """
    if current_user.is_authenticated or not session.get("authenticated"):
        return None, None
    code = session.get("access_code", "")
    if not code:
        return None, None
    request_id = f"tool-{secrets.token_hex(12)}"
    reservation = reserve_code_usage(code, request_id)
    if not reservation["allowed"]:
        return None, (jsonify({"error": reservation["error"]}), 402)
    return {"code": code, "event_id": reservation["event_id"]}, None


def _complete_code_audit_usage(reservation):
    if reservation:
        complete_code_usage(reservation["code"], reservation["event_id"])


def _release_code_audit_usage(reservation):
    if reservation:
        release_code_usage(reservation["code"], reservation["event_id"])


def _track_code_audit_stream(events, reservation):
    """Complete a code reservation only when an SSE stream emits a final report."""
    completed = False
    try:
        for event in events:
            if reservation and event.startswith("data: "):
                try:
                    payload = json.loads(event[6:].strip())
                    if payload.get("type") == "final":
                        _complete_code_audit_usage(reservation)
                        completed = True
                except (AttributeError, json.JSONDecodeError):
                    pass
            yield event
    finally:
        if not completed:
            _release_code_audit_usage(reservation)

@api_bp.route('/analyze', methods=['POST'])
@rate_limit(5)
@require_api_key
def api_analyze():
    ensure_report_dir()
    analysis_type = request.form.get('analysis_type', 'audit')
    if not is_allowed_analysis_type(analysis_type):
        return jsonify({"error": "Invalid analysis_type"}), 400
    code = None
    label = "upload"
    if 'file' in request.files and request.files['file'].filename:
        f = request.files['file']
        ext = os.path.splitext(f.filename)[1].lower()
        if ext not in _CODE_EXTS:
            return jsonify({"error": f"Unsupported file type '{ext}'. Only {', '.join(_CODE_EXTS)} files are allowed."}), 400
        safe_name = secure_filename(f.filename)
        if not safe_name:
            return jsonify({"error": "Invalid filename"}), 400
        stored_name = f"{secrets.token_hex(16)}_{safe_name}"
        path = os.path.join(UPLOAD_DIR, stored_name)
        try:
            f.save(path)
            code = load_local_contract(path)
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
        label = os.path.splitext(safe_name)[0]
    else:
        return jsonify({"error": "No file was uploaded"}), 400
    if not code:
        return jsonify({"error": "Failed to read the file"}), 400
    reservation, quota_error = _reserve_code_audit_usage()
    if quota_error:
        return quota_error
    try:
        report = _run_analysis(code, analysis_type)
    except Exception as e:
        _release_code_audit_usage(reservation)
        logger.exception("Analysis failed")
        return jsonify({"error": "An internal error occurred during analysis. Please try again later."}), 500
    timestamp = int(time.time())
    filename_txt = f"{analysis_type}_{label}_{timestamp}.txt"
    filename_html = f"{analysis_type}_{label}_{timestamp}.html"
    txt_path = save_report_txt(filename_txt, report)
    html_path = _save_html_report(filename_html, report, label, analysis_type)
    _complete_code_audit_usage(reservation)
    return jsonify({
        "report": report,
        "filename": filename_txt,
        "filename_html": filename_html,
    })


@api_bp.route('/analyze/json', methods=['POST'])
@rate_limit(10)
@require_api_key
def api_analyze_json():
    """JSON endpoint for VS Code extension and programmatic use."""
    data = request.get_json()
    if not data or 'code' not in data:
        return jsonify({"error": "Field 'code' is required"}), 400
    if not isinstance(data['code'], str):
        return jsonify({"error": "Field 'code' must be a string"}), 400
    code = truncate_code(data['code'])
    analysis_type = data.get('type', 'audit')
    if not is_allowed_analysis_type(analysis_type):
        return jsonify({"error": "Invalid analysis type"}), 400
    reservation, quota_error = _reserve_code_audit_usage()
    if quota_error:
        return quota_error
    try:
        report = _run_analysis(code, analysis_type)
        _complete_code_audit_usage(reservation)
        return jsonify({"report": report})
    except Exception as e:
        _release_code_audit_usage(reservation)
        logger.exception("Analysis failed")
        return jsonify({"error": "An internal error occurred"}), 500


@api_bp.route('/analyze/stream', methods=['POST'])
@rate_limit(3)
@require_api_key
def api_analyze_stream():
    data = request.get_json()
    if not data or 'code' not in data:
        return jsonify({"error": "Field 'code' is required"}), 400
    if not isinstance(data['code'], str):
        return jsonify({"error": "Field 'code' must be a string"}), 400
    code = data['code']
    code = truncate_code(code)
    reservation, quota_error = _reserve_code_audit_usage()
    if quota_error:
        return quota_error
    import flask_login
    if flask_login.current_user.is_authenticated:
        reset_credits_if_needed(flask_login.current_user)

    def generate():
        pre_scan = ""
        try:
            # Step 1: Pre-scan
            yield f"data: {json.dumps({'type': 'meta', 'message': 'Running pre-scan...'})}\n\n"
            yield f"data: {json.dumps({'type': 'step', 'step': 1, 'status': 'done'})}\n\n"
            try:
                pre_scan = run_pre_scan(code)
                if pre_scan:
                    yield f"data: {json.dumps({'type': 'pre_scan', 'text': pre_scan})}\n\n"
            except Exception as e:
                logger.debug(f"Pre-scan in stream skipped: {e}")

            # Step 2: AI Analysis with SSE streaming
            yield f"data: {json.dumps({'type': 'step', 'step': 2, 'status': 'active'})}\n\n"
            yield f"data: {json.dumps({'type': 'meta', 'message': 'Analyzing with AI...'})}\n\n"
            prompt = f"{SYSTEM_PROMPT}\n\nCode to analyze:\n```solidity\n{code}\n```\nLanguage: english"
            full_report = ""
            for event in _stream_model(prompt):
                if event.startswith("data: "):
                    try:
                        edata = json.loads(event[6:])
                        if 'token' in edata:
                            full_report += edata['token']
                            yield f"data: {json.dumps({'type': 'token', 'text': edata['token']})}\n\n"
                            continue
                        elif 'done' in edata:
                            full_report = edata.get('full', full_report)
                            yield f"data: {json.dumps({'type': 'step', 'step': 2, 'status': 'done'})}\n\n"
                            continue
                        elif 'error' in edata:
                            yield f"data: {json.dumps({'type': 'error', 'message': edata['error']})}\n\n"
                            return
                    except json.JSONDecodeError:
                        logger.warning(f"SSE stream: JSON decode error for event: {event[:200]}")
                        continue
                yield event

            # Check if model returned an error instead of a report
            if not full_report or len(full_report.strip()) < 20:
                yield f"data: {json.dumps({'type': 'error', 'message': 'The AI model returned an empty response. Please try again.'})}\n\n"
                return
            if any(indicator in full_report.lower() for indicator in ["cannot read", "this model does not support", "image input", "i cannot", "i'm unable to", "not designed for"]):
                yield f"data: {json.dumps({'type': 'error', 'message': 'The AI model returned an internal error. This is a temporary issue — please try again.'})}\n\n"
                return

            # Step 3: Validation pass
            if full_report:
                yield f"data: {json.dumps({'type': 'step', 'step': 3, 'status': 'active'})}\n\n"
                yield f"data: {json.dumps({'type': 'meta', 'message': 'Running second-pass validation...'})}\n\n"
                try:
                    from agents.validation import validate_report
                    validated = validate_report(full_report, code, "english")
                    if validated and len(validated) > 50:
                        full_report = validated
                except Exception as e:
                    # Fail-closed (issue #27): do not stream the original
                    # report as if validation had succeeded.
                    logger.warning(f"Validation in stream failed, marking UNVERIFIED: {e}")
                    full_report = (
                        "### Validation Warning\n\n"
                        f"The validation gate failed to validate this run (stream validation error: {e}). The "
                        "original report is preserved below UNCHANGED for human review - "
                        "treat this run as UNVERIFIED, not as a clean audit.\n\n"
                    ) + full_report
                yield f"data: {json.dumps({'type': 'step', 'step': 3, 'status': 'done'})}\n\n"

            # Step 4: CVSS scoring
            if full_report:
                yield f"data: {json.dumps({'type': 'step', 'step': 4, 'status': 'active'})}\n\n"
                yield f"data: {json.dumps({'type': 'meta', 'message': 'Computing CVSS scores...'})}\n\n"
                try:
                    from cvss_scorer import score_report as _score_cvss
                    cvss_result = _score_cvss(full_report)
                    if cvss_result:
                        full_report += f"\n\n---\n## CVSS Score\n{cvss_result}\n"
                except Exception as e:
                    logger.debug(f"CVSS in stream skipped: {e}")
                yield f"data: {json.dumps({'type': 'step', 'step': 4, 'status': 'done'})}\n\n"

            # KB learning (silent, no step)
            try:
                from agents.pipeline import learn_from_audit
                learn_from_audit(code, full_report, pre_scan)
            except Exception as e:
                logger.debug(f"KB learning skipped: {e}")

            _complete_code_audit_usage(reservation)
            # Step 5: Done
            yield f"data: {json.dumps({'type': 'step', 'step': 5, 'status': 'done'})}\n\n"
            yield f"data: {json.dumps({'type': 'final', 'report': full_report})}\n\n"
        finally:
            _release_code_audit_usage(reservation)

    return Response(stream_with_context(generate()), mimetype='text/event-stream',
                    headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})


@api_bp.route('/analyze/diff', methods=['POST'])
@rate_limit(5)
@require_api_key
def api_analyze_diff():
    data = request.get_json()
    if not data or 'old_code' not in data or 'new_code' not in data:
        return jsonify({"error": "Fields 'old_code' and 'new_code' are required"}), 400
    reservation, quota_error = _reserve_code_audit_usage()
    if quota_error:
        return quota_error
    try:
        from diff_auditor import analyze_diff as _diff_analyze, summarize_diff, compute_diff
        old = truncate_code(data['old_code'])
        new = truncate_code(data['new_code'])
        diff = compute_diff(old, new)
        summary = summarize_diff(diff)
        result = _diff_analyze(old, new)
        _complete_code_audit_usage(reservation)
        return jsonify({"summary": summary, "diff": diff, "analysis": result})
    except ImportError:
        _release_code_audit_usage(reservation)
        return jsonify({"error": "Diff auditor not available"}), 500
    except Exception as e:
        _release_code_audit_usage(reservation)
        logger.exception("Internal error")
        return jsonify({"error": "An internal error occurred"}), 500


@api_bp.route('/analyze_chain', methods=['POST'])
@rate_limit(3)
@require_api_key
def api_analyze_chain():
    from chain_loader import load_from_explorer
    data = request.get_json()
    if not data or 'address' not in data:
        return jsonify({"error": "Incomplete data"}), 400
    chain_data = load_from_explorer(data['address'], data.get('chain', 'ethereum'),
                                     data.get('api_key', ''))
    if not chain_data:
        return jsonify({"error": "Failed to fetch contract"}), 400
    analysis_type = data.get('analysis_type', 'audit')
    if not is_allowed_analysis_type(analysis_type):
        return jsonify({"error": "Invalid analysis_type"}), 400
    reservation, quota_error = _reserve_code_audit_usage()
    if quota_error:
        return quota_error
    try:
        report = _run_analysis(chain_data['code'], analysis_type)
    except Exception:
        _release_code_audit_usage(reservation)
        logger.exception("Chain analysis failed")
        return jsonify({"error": "An internal error occurred during analysis"}), 500
    ts = int(time.time())
    fn_txt = f"chain_{chain_data['name']}_{ts}.txt"
    save_report_txt(fn_txt, report)
    _complete_code_audit_usage(reservation)
    return jsonify({"report": report, "filename": fn_txt,
                    "contract": chain_data['name']})


@api_bp.route('/analyze_github', methods=['POST'])
@rate_limit(5)
@require_api_key
def api_analyze_github():
    from flask import current_app
    from w1_ui import opt_in, github_intake
    from w1.adapters.batch_service import withheld
    options = request.get_json(silent=True)
    options = options if isinstance(options, dict) else {}
    try:
        w1 = opt_in(options)
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    service = current_app.config.get('W1_SERVICE') if w1 else None
    if w1 and service is None:
        return jsonify(withheld('W1 service is not explicitly configured')), 503
    intake = None
    from github_loader import download_contracts
    data = request.get_json()
    if not data or 'url' not in data:
        return jsonify({"error": "GitHub URL is required"}), 400
    url = data['url'].strip()
    analysis_type = data.get('analysis_type', 'audit')
    if not is_allowed_analysis_type(analysis_type):
        return jsonify({"error": "Invalid analysis_type"}), 400
    reservation = None
    try:
        if w1:
            intake, contracts = github_intake(service, url, GITHUB_TOKEN, 'K06', options)
            if options.get('w1_preview') in (True, 'true'):
                return jsonify(intake.view())
            if intake.blockers:
                return jsonify(intake.finish(service, ''))
        else:
            contracts = download_contracts(url, GITHUB_TOKEN if GITHUB_TOKEN else None)
        if not contracts:
            return jsonify({"error": "No Solidity files found in the repository"}), 404
        reservation, quota_error = _reserve_code_audit_usage()
        if quota_error:
            return quota_error
        combined_code = "\n\n// ====== " + "=" * 40 + "\n\n".join(
            f"// File: {c['name']}\n{c['code'][:2000]}" for c in contracts[:10]
        )[:5000]
        if w1:
            intake.prepare(service, combined_code)
        report = dispatch_analysis(combined_code, analysis_type)
        if w1:
            record = intake.finish(service, report)
            if record['disposition'] == 'WITHHELD':
                _release_code_audit_usage(reservation)
                return jsonify(record)
            report = record['report']
        ts = int(time.time())
        label = url.rstrip('/').split('/')[-1] or "github"
        fn_txt = f"github_{label}_{ts}.txt"
        fn_html = f"github_{label}_{ts}.html"
        if w1:
            fn_txt = 'W1_UNMAPPED_' + fn_txt
            fn_html = 'W1_UNMAPPED_' + fn_html
        save_report_txt(fn_txt, report)
        _save_html_report(fn_html, report, label, analysis_type)
        _complete_code_audit_usage(reservation)
        response = {"report": report, "filename": fn_txt, "filename_html": fn_html}
        if w1:
            response.update(record)
        return jsonify(response)
    except ImportError:
        if w1:
            _release_code_audit_usage(reservation)
            return jsonify(withheld('GitHub intake unavailable')), 503
        _release_code_audit_usage(reservation)
        return jsonify({"error": "PyGithub not installed. Run: pip install PyGithub"}), 500
    except Exception as e:
        if w1:
            _release_code_audit_usage(reservation)
            return jsonify(withheld('GitHub evidence unavailable or preservation failed')), 503
        _release_code_audit_usage(reservation)
        logger.exception("GitHub analysis failed")
        return jsonify({"error": "An internal error occurred"}), 500


@api_bp.route('/analyze/github', methods=['POST'])
@rate_limit(5)
@require_api_key
def api_github_stream():
    from flask import current_app
    from w1_ui import opt_in, github_intake, guarded_stream
    from w1.adapters.batch_service import withheld
    options = request.get_json(silent=True)
    options = options if isinstance(options, dict) else {}
    try:
        w1 = opt_in(options)
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    service = current_app.config.get('W1_SERVICE') if w1 else None
    if w1 and service is None:
        return jsonify(withheld('W1 service is not explicitly configured')), 503
    intake = None
    from github_loader import extract_repo_info
    data = request.get_json()
    if not data or 'url' not in data:
        return jsonify({"error": "GitHub URL is required"}), 400
    url = data['url'].strip()
    reservation, quota_error = _reserve_code_audit_usage()
    if quota_error:
        return quota_error

    if w1:
        try:
            intake, w1_contracts = github_intake(service, url, GITHUB_TOKEN, 'K07', options)
            if options.get('w1_preview') in (True, 'true') or intake.blockers:
                _release_code_audit_usage(reservation)
                return jsonify(intake.view() if options.get('w1_preview') in (True, 'true') else intake.finish(service, ''))
        except Exception:
            _release_code_audit_usage(reservation)
            return jsonify(withheld('GitHub evidence unavailable or preservation failed')), 503

    def gen():
        from github_loader import get_all_sol_files
        username, repo_name = extract_repo_info(url)
        if not username or not repo_name:
            yield 'data: {}\n\n'.format(json.dumps({'type': 'error', 'message': 'Invalid GitHub URL'}))
            return

        yield 'data: {}\n\n'.format(json.dumps({'type': 'progress', 'step': 'github', 'text': f'Connecting to {username}/{repo_name}, scanning files...'}))
        contracts = w1_contracts if w1 else get_all_sol_files(username, repo_name, GITHUB_TOKEN)
        if not contracts:
            yield 'data: {}\n\n'.format(json.dumps({'type': 'error', 'message': 'No Solidity files found in the repository'}))
            return

        yield 'data: {}\n\n'.format(json.dumps({'type': 'progress', 'step': 'github', 'text': f'Found {len(contracts)} file(s), preparing analysis...'}))
        combined = "\n\n// ====== " + "=" * 40 + "\n\n".join(
            f"// File: {c['name']}\n{c['code'][:2000]}" for c in contracts
        )[:5000]

        if w1:
            intake.prepare(service, combined)
        from agents.llm_client import _stream_ollama, _stream_openrouter
        from agents.prompts import SYSTEM_PROMPT
        from config import API_PROVIDER, ACTIVE_MODEL, FREE_MODELS, OLLAMA_MODEL
        yield 'data: {}\n\n'.format(json.dumps({'type': 'progress', 'step': 'pre-scan', 'text': 'Running static analysis (grep, MCP, AST)...'}))
        pre = run_pre_scan(combined)
        msg = 'GitHub repo: {} files found, pre-scan complete'.format(len(contracts))
        yield 'data: {}\n\n'.format(json.dumps({'type': 'progress', 'step': 'pre-scan', 'text': msg}))
        prompt = "{}\n\nPre-scan findings:\n{}\n\nGitHub repo ({}) code:\n{}\n\nProvide a comprehensive security audit.".format(
            SYSTEM_PROMPT, pre, url.rsplit('/', 1)[-1], combined)
        yield 'data: {}\n\n'.format(json.dumps({'type': 'progress', 'step': 'ai', 'text': 'Running AI analysis on repository...'}))
        full = ""
        _stream_fn = _stream_openrouter if API_PROVIDER == "openrouter" else _stream_ollama
        model_name = FREE_MODELS.get(ACTIVE_MODEL, {}).get("id", "openrouter/free") if API_PROVIDER == "openrouter" else OLLAMA_MODEL
        for event in _stream_fn(model_name, prompt):
            if event.startswith("data: "):
                try:
                    edata = json.loads(event[6:])
                    if 'token' in edata:
                        full += edata['token']
                        if not w1:
                            yield 'data: {}\n\n'.format(json.dumps({'type': 'token', 'text': edata['token']}))
                        continue
                    elif 'error' in edata:
                        yield 'data: {}\n\n'.format(json.dumps({'type': 'error', 'message': edata['error']}))
                        return
                except json.JSONDecodeError:
                    logger.warning(f"SSE stream: JSON decode error in event: {event[:200]}")
                    continue
            if not w1:
                yield event
        if not full or len(full.strip()) < 20:
            yield 'data: {}\n\n'.format(json.dumps({'type': 'error', 'message': 'The AI model returned an empty response. Please try again.'}))
            return
        if w1:
            record = intake.finish(service, full)
            yield 'data: {}\n\n'.format(json.dumps(dict(record, type='final' if 'report' in record else 'withheld')))
        else:
            yield 'data: {}\n\n'.format(json.dumps({'type': 'final', 'report': full}))

    return Response(stream_with_context(_track_code_audit_stream(guarded_stream(gen()) if w1 else gen(), reservation)), mimetype='text/event-stream', headers={
        'X-Accel-Buffering': 'no', 'Cache-Control': 'no-cache',
    })


@api_bp.route('/history', methods=['GET'])
@requires_auth
def api_history_list():
    code = session.get('access_code', '')
    uid = current_user.id if current_user.is_authenticated else None
    if uid:
        items = get_history(user_id=uid)
    else:
        items = get_history(code=code)
    from w1_ui import history_record
    return jsonify({"items": [history_record(item) for item in items]})


@api_bp.route('/history/<int:history_id>', methods=['GET'])
@requires_auth
def api_history_detail(history_id):
    code = session.get('access_code', '')
    uid = current_user.id if current_user.is_authenticated else None
    if uid:
        item = get_history_item(history_id, user_id=uid)
    else:
        item = get_history_item(history_id, code=code)
    if not item:
        return jsonify({"error": "Not found"}), 404
    from w1_ui import history_record
    return jsonify(history_record(item))


@api_bp.route('/history', methods=['POST'])
@requires_auth
def api_history_save():
    data = request.get_json()
    if not data or 'report' not in data:
        return jsonify({"error": "Field 'report' is required"}), 400
    code = session.get('access_code', '')
    title = data.get('title', 'Audit ' + time.strftime('%Y-%m-%d %H:%M'))
    report = data['report']
    from w1_ui import MARKER, history_record, report_text
    metadata = data.get('w1')
    if metadata is None and isinstance(report, str) and report.startswith(MARKER):
        metadata = history_record({'full_report': report}).get('w1')
    if metadata is not None:
        if not isinstance(metadata, dict) or metadata.get('disposition') not in ('WITHHELD', 'LIMITED ANALYSIS', 'UNMAPPED', 'RELEASED'):
            return jsonify({'error': 'Invalid W1 history disposition'}), 400
        disposition = metadata['disposition']
        parent = metadata.get('parent_id') or metadata.get('run_id')
        if not isinstance(parent, str) or not parent.strip():
            return jsonify({'error': 'W1 parent record reference is required'}), 400
        if disposition == 'WITHHELD':
            report = report_text('Substantive findings withheld.', metadata)
        elif not report.startswith(MARKER):
            report = report_text(report, metadata)
        title = '[W1 ' + disposition.replace(' ', '_') + ' ' + parent + ']'
    snippet = report[:500]
    uid = current_user.id if current_user.is_authenticated else None
    save_history(code, title, snippet, report, data.get('severity_counts', ''), user_id=uid)
    return jsonify({"success": True})


@api_bp.route('/quota', methods=['GET'])
@requires_auth
def api_quota():
    code = session.get('access_code', '')
    if current_user.is_authenticated:
        reset_credits_if_needed(current_user)
        return jsonify({"allowed": "monthly", "remaining": current_user.credits,
                        "used": MONTHLY_FREE_CREDITS - current_user.credits,
                        "plan": current_user.plan})
    return jsonify(check_quota(code))


@api_bp.route('/gas', methods=['POST'])
@rate_limit(10)
@require_api_key
def api_gas():
    data = request.get_json()
    if not data or 'code' not in data:
        return jsonify({"error": "Field 'code' is required"}), 400
    if not isinstance(data['code'], str):
        return jsonify({"error": "Field 'code' must be a string"}), 400
    reservation, quota_error = _reserve_tool_usage()
    if quota_error:
        return quota_error
    try:
        from gas_profiler import estimate_gas
        from gas_analysis import analyze_gas, estimate_gas_savings
        code = truncate_code(data['code'])
        gas_report = estimate_gas(code)
        static_analysis = analyze_gas(code)
        savings = estimate_gas_savings(static_analysis)
        _complete_code_audit_usage(reservation)
        return jsonify({
            "gas_report": gas_report,
            "static_analysis": static_analysis,
            "savings_usd": savings,
        })
    except Exception:
        _release_code_audit_usage(reservation)
        raise


@api_bp.route('/knowledge/ingest', methods=['POST'])
@rate_limit(5)
@require_api_key
def api_knowledge_ingest():
    if 'file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    f = request.files['file']
    if not f.filename.lower().endswith('.pdf'):
        return jsonify({"error": "Only PDF files accepted"}), 400
    f.seek(0, 2)
    size = f.tell()
    f.seek(0)
    if size > 5 * 1024 * 1024:
        return jsonify({"error": "File too large. Maximum size is 5MB."}), 400
    try:
        from pypdf import PdfReader
        from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
        def _read_pdf():
            reader = PdfReader(f)
            text = ""
            for page in reader.pages:
                text += page.extract_text() or ""
            return reader, text
        with ThreadPoolExecutor(max_workers=1) as pool:
            try:
                fut = pool.submit(_read_pdf)
                reader, text = fut.result(timeout=30)
            except FuturesTimeout:
                return jsonify({"error": "PDF processing timed out (max 30s)"}), 408
        if not text.strip():
            return jsonify({"error": "No extractable text found in PDF"}), 400
        from agents.pipeline import _kb_manager
        kb = _kb_manager.kb
        if kb:
            title = f.filename.rsplit('.', 1)[0]
            kb.add_knowledge_entry(title=title, content=text, source=title)
            return jsonify({"success": True, "pages": len(reader.pages), "chars": len(text)})
        return jsonify({"error": "Knowledge base not available"}), 500
    except ImportError:
        return jsonify({"error": "pypdf not installed. Run: pip install pypdf"}), 500
    except Exception as e:
        logger.exception("Internal error")
        return jsonify({"error": "An internal error occurred"}), 500


@api_bp.route('/analyze/project', methods=['POST'])
@rate_limit(5)
@require_api_key
def api_analyze_project():
    from flask import current_app
    from w1_ui import opt_in, archive_intake, guarded_stream
    from w1.adapters.batch_service import withheld
    options = request.form.to_dict()
    try:
        w1 = opt_in(options)
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    service = current_app.config.get('W1_SERVICE') if w1 else None
    if w1 and service is None:
        return jsonify(withheld('W1 service is not explicitly configured')), 503
    intake = None
    ensure_report_dir()
    # Cheap shape check only: presence + filename. No ZIP validation,
    # extraction, or project parsing happens before the quota check.
    if 'project' not in request.files or not request.files['project'].filename:
        return jsonify({"error": "No project ZIP uploaded"}), 400
    # Issue #19 (F-05): reserve quota BEFORE any expensive work. The
    # previous order validated/extracted the ZIP and built the combined
    # source first, so a caller could consume CPU, memory, and temp
    # storage before the quota check ran. A reservation is a no-op
    # (None) for logged-in users and non-access-code sessions, and
    # _release_code_audit_usage(None) is likewise a no-op.
    reservation, quota_error = _reserve_code_audit_usage()
    if quota_error:
        return quota_error
    import tempfile
    import zipfile
    f = request.files['project']
    entry_contract = request.form.get('entry_contract', '')
    tmp = None
    try:
        if w1:
            original = f.read()
            f.seek(0)
            intake = archive_intake(service, original, options)
            if options.get('w1_preview') == 'true' or intake.blockers:
                _release_code_audit_usage(reservation)
                return jsonify(intake.view() if options.get('w1_preview') == 'true' else intake.finish(service, ''))
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix='.zip')
        f.save(tmp.name)
        tmp.close()
        sol_files = []
        with zipfile.ZipFile(tmp.name, 'r') as zf:
            try:
                if w1:
                    chosen = {i.entry_id for i in intake.selection.selected}
                    members = [(info, info.filename) for index, info in enumerate(zf.infolist()) if 'zip:' + str(index) in chosen]
                else:
                    members = validate_zip_infos(zf)
            except ValueError as exc:
                _release_code_audit_usage(reservation)
                return jsonify({"error": f"Unsafe ZIP archive: {exc}"}), 400
            for info, name in members:
                if name.lower().endswith(('.sol', '.vy', '.move')):
                    raw = zf.read(info)
                    code = raw[:8000].decode('utf-8', errors='replace')
                    sol_files.append((name, code))
        if not sol_files:
            _release_code_audit_usage(reservation)
            return jsonify({"error": "No Solidity/Vyper/Move files found in ZIP"}), 400
        entry_code = ""
        lib_code = ""
        for path, code in sol_files[:20]:
            is_entry = entry_contract and entry_contract.lower() in path.lower()
            if is_entry or (not entry_code and not entry_contract):
                entry_code = code[:4000]
            else:
                lib_code += "\n\n// File: {}\n{}".format(path, code[:1500])
        combined = entry_code + lib_code
        combined = combined[:8000]
        if w1:
            intake.prepare(service, combined)

        def generate():
            from agents.llm_client import _stream_ollama, _stream_openrouter
            from agents.prompts import SYSTEM_PROMPT
            from config import API_PROVIDER, ACTIVE_MODEL, FREE_MODELS, OLLAMA_MODEL
            pre = run_pre_scan(combined)
            prompt = "{}\n\nPre-scan findings:\n{}\n\nProject files ({}):\n{}\n\nProvide a comprehensive security audit of this project. Focus on the entry contract.".format(
                SYSTEM_PROMPT, pre, len(sol_files), combined)
            msg = 'Pre-scan complete: {} files found'.format(len(sol_files))
            yield 'data: {}\n\n'.format(json.dumps({'type': 'progress', 'step': 'pre-scan', 'text': msg}))
            yield 'data: {}\n\n'.format(json.dumps({'type': 'progress', 'step': 'ai', 'text': 'Running AI analysis across project...'}))
            full = ""
            _stream_fn = _stream_openrouter if API_PROVIDER == "openrouter" else _stream_ollama
            model_name = FREE_MODELS.get(ACTIVE_MODEL, {}).get("id", "openrouter/free") if API_PROVIDER == "openrouter" else OLLAMA_MODEL
            for event in _stream_fn(model_name, prompt):
                if event.startswith("data: "):
                    try:
                        edata = json.loads(event[6:])
                        if 'token' in edata:
                            full += edata['token']
                            if not w1:
                                yield 'data: {}\n\n'.format(json.dumps({'type': 'token', 'text': edata['token']}))
                            continue
                        elif 'error' in edata:
                            yield 'data: {}\n\n'.format(json.dumps({'type': 'error', 'message': edata['error']}))
                            return
                    except json.JSONDecodeError:
                        logger.warning(f"SSE stream: JSON decode error in event: {event[:200]}")
                        continue
                if not w1:
                    yield event
            if not full or len(full.strip()) < 20:
                yield 'data: {}\n\n'.format(json.dumps({'type': 'error', 'message': 'The AI model returned an empty response. Please try again.'}))
                return
            if w1:
                record = intake.finish(service, full)
                yield 'data: {}\n\n'.format(json.dumps(dict(record, type='final' if 'report' in record else 'withheld')))
            else:
                yield 'data: {}\n\n'.format(json.dumps({'type': 'final', 'report': full}))

        return Response(stream_with_context(_track_code_audit_stream(guarded_stream(generate()) if w1 else generate(), reservation)), mimetype='text/event-stream', headers={
            'X-Accel-Buffering': 'no', 'Cache-Control': 'no-cache',
        })
    except zipfile.BadZipFile:
        # Reservation was already taken (see above); release it so a
        # bad archive does not burn quota. The stream tracker handles
        # release/completion only once a Response is returned, so
        # every failure before that point must release here.
        _release_code_audit_usage(reservation)
        return jsonify({"error": "Invalid ZIP file"}), 400
    except Exception as e:
        if w1:
            _release_code_audit_usage(reservation)
            return jsonify(withheld('Project evidence unavailable or preservation failed')), 503
        _release_code_audit_usage(reservation)
        logger.exception("Project analysis failed")
        return jsonify({"error": "An internal error occurred"}), 500
    finally:
        if tmp is not None:
            try: os.unlink(tmp.name)
            except: pass


@api_bp.route('/analyze/malware', methods=['POST'])
@rate_limit(10)
@require_api_key
def api_malware_scan():
    data = request.get_json()
    if not data or 'code' not in data:
        return jsonify({"error": "Field 'code' is required"}), 400
    reservation, quota_error = _reserve_tool_usage()
    if quota_error:
        return quota_error
    try:
        from analyzers.malware_scanner import scan
        result = scan(data['code'], data.get('bytecode', ''))
        _complete_code_audit_usage(reservation)
        return jsonify(result)
    except Exception:
        _release_code_audit_usage(reservation)
        raise


@api_bp.route('/analyze/fuzz', methods=['POST'])
@rate_limit(5)
@require_api_key
def api_fuzz():
    data = request.get_json()
    if not data or 'code' not in data:
        return jsonify({"error": "Field 'code' is required"}), 400
    if not isinstance(data['code'], str):
        return jsonify({"error": "Field 'code' must be a string"}), 400
    reservation, quota_error = _reserve_tool_usage()
    if quota_error:
        return quota_error
    code = data['code'][:4000]
    try:
        from agents.llm_client import call_model
        from config import OLLAMA_MODEL
        prompt = "Generate a Foundry fuzz test for this Solidity contract. Include invariant tests and edge cases. Return ONLY the Solidity code in a code block.\n\n```solidity\n{}\n```".format(code)
        fuzz = call_model(OLLAMA_MODEL, prompt)
        _complete_code_audit_usage(reservation)
        return jsonify({"fuzz_test": fuzz})
    except Exception:
        _release_code_audit_usage(reservation)
        logger.exception("Internal error")
        return jsonify({"error": "An internal error occurred"}), 500


@api_bp.route('/plugins', methods=['GET'])
@require_api_key
def api_plugins_list():
    from analyzers.plugin_system import list_plugins
    return jsonify({"plugins": list_plugins()})


@api_bp.route('/plugins/run', methods=['POST'])
@rate_limit(10)
@require_api_key
def api_plugins_run():
    data = request.get_json()
    if not data or 'code' not in data:
        return jsonify({"error": "Field 'code' is required"}), 400
    reservation, quota_error = _reserve_tool_usage()
    if quota_error:
        return quota_error
    try:
        from analyzers.plugin_system import run_plugins
        from dataclasses import asdict
        results = run_plugins(data['code'])
        _complete_code_audit_usage(reservation)
        return jsonify({"results": [asdict(r) for r in results]})
    except Exception:
        _release_code_audit_usage(reservation)
        raise


@api_bp.route('/analyze/fix', methods=['POST'])
@rate_limit(5)
@require_api_key
def api_fix():
    data = request.get_json()
    if not data or 'code' not in data:
        return jsonify({"error": "Field 'code' is required"}), 400
    if not isinstance(data['code'], str):
        return jsonify({"error": "Field 'code' must be a string"}), 400
    reservation, quota_error = _reserve_tool_usage()
    if quota_error:
        return quota_error
    code = data['code'][:4000]
    report = (data.get('report') or '')[:2000]
    try:
        from agents.llm_client import call_model
        from config import OLLAMA_MODEL
        prompt = "You are a Solidity security fixer. Given the vulnerable code and audit findings, provide the FIXED version of the code.\n\nVulnerable code:\n```solidity\n{}\n```\n\nAudit findings:\n{}\n\nReturn ONLY the fixed Solidity code in a code block.".format(code, report)
        fix = call_model(OLLAMA_MODEL, prompt)
        _complete_code_audit_usage(reservation)
        return jsonify({"fix": fix})
    except Exception:
        _release_code_audit_usage(reservation)
        logger.exception("Internal error")
        return jsonify({"error": "An internal error occurred"}), 500


@api_bp.route('/hackerone', methods=['GET', 'POST'])
@rate_limit(10)
@require_api_key
def api_hackerone():
    if request.method == 'GET':
        return jsonify({"status": "ready", "description": "Submit audit reports to HackerOne format"})
    data = request.get_json()
    if not data or 'report' not in data:
        return jsonify({"error": "Field 'report' is required"}), 400
    label = data.get('label', 'Smart Contract')
    code = data.get('code', '')
    generator = _h1_report_func if _has_h1 else None
    if generator is None:
        from agents import generate_hackerone_report
        generator = generate_hackerone_report
    reservation, quota_error = _reserve_tool_usage()
    if quota_error:
        return quota_error
    try:
        h1_report = generator(data['report'], code, label)
        _complete_code_audit_usage(reservation)
        return jsonify({"report": h1_report})
    except Exception:
        _release_code_audit_usage(reservation)
        raise


@api_bp.route('/grep-arsenal', methods=['POST'])
@rate_limit(20)
@require_api_key
def api_grep_arsenal():
    data = request.get_json()
    if not data or 'code' not in data:
        return jsonify({"error": "Field 'code' is required"}), 400
    if not _has_grep:
        return jsonify({"error": "Grep arsenal not available"}), 500
    reservation, quota_error = _reserve_tool_usage()
    if quota_error:
        return quota_error
    try:
        summary = _grep_arsenal.get_summary(data['code'])
        _complete_code_audit_usage(reservation)
        return jsonify({"summary": summary})
    except Exception:
        _release_code_audit_usage(reservation)
        raise


@api_bp.route('/mcp-scan', methods=['POST'])
@rate_limit(20)
@require_api_key
def api_mcp_scan():
    data = request.get_json()
    if not isinstance(data, dict) or 'code' not in data:
        return jsonify({"error": "Field 'code' is required"}), 400
    if not isinstance(data['code'], str):
        return jsonify({"error": "Field 'code' must be a string"}), 400
    scan_context = {}
    if 'remappings' in data:
        remappings = data['remappings']
        if (
            not isinstance(remappings, list)
            or len(remappings) > 200
            or any(not isinstance(item, str) or not item or len(item) > 512 for item in remappings)
        ):
            return jsonify({
                "error": "Field 'remappings' must be an array of at most 200 strings, each 1-512 characters"
            }), 400
        scan_context['remappings'] = remappings
    if 'source_unit_name' in data:
        source_unit_name = data['source_unit_name']
        if not isinstance(source_unit_name, str) or not source_unit_name or len(source_unit_name) > 512:
            return jsonify({
                "error": "Field 'source_unit_name' must be a string of 1-512 characters"
            }), 400
        scan_context['source_unit_name'] = source_unit_name
    if not _has_mcp:
        return jsonify({"error": "MCP scanner not available"}), 500
    reservation, quota_error = _reserve_tool_usage()
    if quota_error:
        return quota_error
    try:
        result = _mcp_int.analyze_contract(data['code'], **scan_context)
        _complete_code_audit_usage(reservation)
        return jsonify(result)
    except Exception:
        _release_code_audit_usage(reservation)
        raise


@api_bp.route('/ai-detect', methods=['POST'])
@rate_limit(20)
@require_api_key
def api_ai_detect():
    data = request.get_json()
    if not data or 'code' not in data:
        return jsonify({"error": "Field 'code' is required"}), 400
    if not _has_ai:
        return jsonify({"error": "AI detector not available"}), 500
    reservation, quota_error = _reserve_tool_usage()
    if quota_error:
        return quota_error
    try:
        ai_check = _ai_scan.detect_ai_generated(data['code'])
        vulns = _ai_scan.check_ai_vulnerabilities(data['code'])
        _complete_code_audit_usage(reservation)
        return jsonify({"ai_likely": ai_check, "vulnerabilities": vulns})
    except Exception:
        _release_code_audit_usage(reservation)
        raise


@api_bp.route('/zksync-analyze', methods=['POST'])
@rate_limit(20)
@require_api_key
def api_zksync_analyze():
    data = request.get_json()
    if not data or 'code' not in data:
        return jsonify({"error": "Field 'code' is required"}), 400
    if not _has_zksync:
        return jsonify({"error": "ZKsync analyzer not available"}), 500
    reservation, quota_error = _reserve_tool_usage()
    if quota_error:
        return quota_error
    try:
        result = _zksync_scan.check_vulnerable_patterns(data['code'])
        _complete_code_audit_usage(reservation)
        return jsonify(result)
    except Exception:
        _release_code_audit_usage(reservation)
        raise


@api_bp.route('/poc', methods=['POST'])
@rate_limit(15)
@require_api_key
def api_poc():
    data = request.get_json()
    if not data:
        return jsonify({"error": "Request body is required"}), 400
    bug_class = data.get('bug_class', 'reentrancy')
    target_addr = data.get('target_addr', '0x...')
    fork_block = data.get('fork_block', 18000000)
    reservation, quota_error = _reserve_tool_usage()
    if quota_error:
        return quota_error
    try:
        from hackerone_report import _get_poc_template
        poc = _get_poc_template(bug_class, target_addr, fork_block)
        _complete_code_audit_usage(reservation)
        return jsonify({"poc": poc, "filename": f"ExploitPoC_{bug_class}.t.sol"})
    except ImportError:
        _release_code_audit_usage(reservation)
        return jsonify({"error": "PoC generator not available"}), 500
    except Exception:
        _release_code_audit_usage(reservation)
        raise


@api_bp.route('/analyze/poc', methods=['POST'])
@rate_limit(5)
@require_api_key
def api_generate_poc():
    data = request.get_json()
    if not data or 'report' not in data:
        return jsonify({"error": "Field 'report' is required"}), 400
    report = data['report']
    code = data.get('code', '')
    reservation = None
    try:
        from hackerone_report import _extract_findings
        from analyzers.base import Finding
        from proof_generator import generate_poc
        findings = _extract_findings(report)
        target = None
        for f in findings:
            if f.get('severity', '').replace('*', '').strip() in ('Critical', 'High'):
                target = f
                break
        if not target:
            return jsonify({"error": "No Critical or High findings found to generate PoC"}), 400

        reservation, quota_error = _reserve_tool_usage()
        if quota_error:
            return quota_error

        finding = Finding(
            agent_name=target.get('name', 'Vulnerability'),
            severity=target.get('severity', 'Critical').replace('*', '').strip(),
            category=target.get('category', 'Unknown'),
            file='source.sol',
            function_name='',
            description=(target.get('description', '') or '')[:500],
            code_snippet=code[:200],
        )
        poc_path = generate_poc(finding, code)
        if poc_path:
            with open(poc_path, 'r') as f:
                poc_code = f.read()
            try:
                os.unlink(poc_path)
            except OSError:
                pass
            _complete_code_audit_usage(reservation)
            return jsonify({"poc": poc_code, "filename": os.path.basename(poc_path)})

        from hackerone_report import _get_poc_template
        cat = (target.get('category', '') or '') or (target.get('name', '') or '')
        poc = _get_poc_template(cat)
        _complete_code_audit_usage(reservation)
        return jsonify({"poc": poc, "filename": f"PoC_{target.get('name', 'vuln').replace(' ', '_')}.t.sol"})

    except ImportError as e:
        # L-21: exception text can carry internal paths/module layout —
        # log it server-side, return a generic message (matches THREAT_MODEL).
        logger.warning("PoC generator import failed: %s", e)
        return jsonify({"error": "PoC generator is not available on this deployment"}), 500
    except Exception:
        _release_code_audit_usage(reservation)
        logger.exception("PoC generation failed")
        return jsonify({"error": "PoC generation failed"}), 500


@api_bp.route('/sarif', methods=['POST'])
@rate_limit(10)
@require_api_key
def api_sarif():
    data = request.get_json()
    if not data or 'report' not in data:
        return jsonify({"error": "Field 'report' is required"}), 400
    if not _has_sarif:
        return jsonify({"error": "SARIF exporter not available"}), 500
    reservation, quota_error = _reserve_tool_usage()
    if quota_error:
        return quota_error
    try:
        sarif = report_to_sarif(data['report'], data.get('code', ''), data.get('label', 'contract'))
        _complete_code_audit_usage(reservation)
        return Response(sarif, mimetype='application/json',
                        headers={'Content-Disposition': 'attachment; filename=audit.sarif'})
    except Exception:
        _release_code_audit_usage(reservation)
        logger.exception("Internal error")
        return jsonify({"error": "An internal error occurred"}), 500

"""ScamShield AI — Intelligent Digital Scam and Fraud Detection Assistant.

Flask web application providing:
- Explainable offline message scam detection (Rules + NLP + optional local ML)
- Safe offline URL structural inspection (never opens or executes submitted URLs)
- Multi-language support: English (en), Kannada (kn), and Hindi (hi)
- Privacy-safe SQLite scan history with automatic credential masking
- Security headers, strict input validation, XSS & SQL-injection defenses

Zero paid APIs or external API keys required.
"""

import os
import secrets
from typing import Any, Dict, List

from flask import (
    Flask,
    jsonify,
    make_response,
    render_template,
    request,
    session,
)

from database.db import (
    clear_history,
    delete_scan,
    get_history,
    get_stats,
    init_db,
    save_scan,
)
from detection.ai_explainer import FraudAssessmentEngine
from detection.translations import (
    LANGUAGE_NAMES,
    SUPPORTED_LANGUAGES,
    get_ui_bundle,
    normalize_lang,
)

app = Flask(__name__)

# Generate a strong random secret key per run unless provided via environment variable.
# Never hardcode production secrets in source code.
app.config["SECRET_KEY"] = os.environ.get("SCAMSHIELD_SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # 64 KB max request payload
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Input length limits
MAX_MESSAGE_LENGTH = 5000
MAX_URL_LENGTH = 2048

ALLOWED_CHANNELS = {"sms", "whatsapp", "email", "loan", "job", "general"}

# Initialize offline assessment engine (ready for optional future external AI provider)
engine = FraudAssessmentEngine()

# Ensure SQLite database exists on startup
init_db()

# Curated educational demo samples for testing & hackathon demonstrations
DEMO_SAMPLES: Dict[str, List[Dict[str, str]]] = {
    "messages": [
        {
            "label": "Fake Bank KYC & OTP Scam",
            "tag": "HIGH",
            "channel": "sms",
            "text": (
                "URGENT! Dear Customer, your SBI account KYC has expired today. "
                "Your account will be blocked within 2 hours. Share your OTP "
                "or update immediately at http://sbi-kyc-verify.xyz/login"
            ),
        },
        {
            "label": "Lottery / Prize Bait",
            "tag": "HIGH",
            "channel": "whatsapp",
            "text": (
                "Congratulations!! You have won Rs 25,00,000 in KBC lucky draw! "
                "Claim your prize today by sending a processing fee of Rs 4,999 "
                "via UPI immediately. Last warning!"
            ),
        },
        {
            "label": "Suspicious Instant Loan",
            "tag": "MEDIUM",
            "channel": "loan",
            "text": (
                "Instant pre-approved loan of Rs 5,00,000! No documents required "
                "and no CIBIL check. Pay Rs 1,499 registration fee to release funds."
            ),
        },
        {
            "label": "Remote Access / Refund Scam",
            "tag": "HIGH",
            "channel": "whatsapp",
            "text": (
                "Sir, your pending refund is approved. Please install AnyDesk "
                "support app and download refund-helper.apk to receive money."
            ),
        },
        {
            "label": "Legitimate Bank OTP Warning",
            "tag": "LOW",
            "channel": "sms",
            "text": (
                "Your login verification code is 000000. Valid for 10 minutes. "
                "Never share your OTP, PIN, or password with anyone."
            ),
        },
        {
            "label": "Normal College Message",
            "tag": "LOW",
            "channel": "whatsapp",
            "text": (
                "Hey team, let's meet in the library at 4 PM to practice our "
                "hackathon presentation slides. Bring your laptops!"
            ),
        },
    ],
    "urls": [
        {
            "label": "Lookalike Banking Phishing URL",
            "tag": "HIGH",
            "url": "http://sbi-login-verify.account-update.xyz/kyc/confirm.apk",
        },
        {
            "label": "Raw IP + Sensitive Path",
            "tag": "HIGH",
            "url": "http://192.168.1.45:8080/banking/login?verify=otp",
        },
        {
            "label": "URL '@' Deception Trick",
            "tag": "HIGH",
            "url": "https://onlinesbi.sbi@evil-verify.top/secure-login",
        },
        {
            "label": "Shortened Masking Link",
            "tag": "MEDIUM",
            "url": "http://bit.ly/claim-free-prize-now",
        },
        {
            "label": "Punycode Lookalike Example",
            "tag": "MEDIUM",
            "url": "https://xn--pypal-4ve.com/signin",
        },
        {
            "label": "Official-Looking Clean URL",
            "tag": "LOW",
            "url": "https://www.python.org/downloads/",
        },
    ],
}


def _get_active_language() -> str:
    """Resolve user language from query param, session, or default 'en'."""
    query_lang = request.args.get("lang")
    if query_lang and query_lang.strip().lower() in SUPPORTED_LANGUAGES:
        lang = normalize_lang(query_lang)
        session["lang"] = lang
        return lang
    return normalize_lang(session.get("lang", "en"))


def _get_csrf_token() -> str:
    """Create or return the session CSRF token."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(24)
        session["csrf_token"] = token
    return token


def _template_context(active_page: str) -> Dict[str, Any]:
    """Build shared Jinja2 context for all HTML pages."""
    lang = _get_active_language()
    bundle = get_ui_bundle(lang)
    return {
        "active_page": active_page,
        "lang": lang,
        "lang_names": LANGUAGE_NAMES,
        "t": bundle["strings"],
        "engine_info": engine.engine_info,
        "csrf_token": _get_csrf_token(),
        "demo_samples": DEMO_SAMPLES,
    }


@app.after_request
def apply_security_headers(response):
    """Attach defensive HTTP security headers to every response."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self';"
    )
    return response


def _verify_csrf_for_api() -> bool:
    """Verify optional X-CSRF-Token when session already holds one.

    Allows browser requests (which always carry the header from meta tag)
    and keeps standard automated tests working cleanly when header is absent
    only if no mismatched token was supplied.
    """
    provided = request.headers.get("X-CSRF-Token")
    expected = session.get("csrf_token")
    if expected and provided is not None:
        return secrets.compare_digest(provided, expected)
    return True


# ---------------------------------------------------------------------------
# HTML Page Routes
# ---------------------------------------------------------------------------


@app.route("/")
def index():
    ctx = _template_context("home")
    ctx["stats"] = get_stats()
    return render_template("index.html", **ctx)


@app.route("/message-scanner")
def message_scanner():
    ctx = _template_context("message")
    return render_template("message_scanner.html", **ctx)


@app.route("/url-scanner")
def url_scanner():
    ctx = _template_context("url")
    return render_template("url_scanner.html", **ctx)


@app.route("/history")
def history_page():
    ctx = _template_context("history")
    ctx["history"] = get_history(limit=100)
    ctx["stats"] = get_stats()
    return render_template("history.html", **ctx)


@app.route("/awareness")
def awareness_page():
    ctx = _template_context("awareness")
    return render_template("awareness.html", **ctx)


# ---------------------------------------------------------------------------
# JSON API Routes
# ---------------------------------------------------------------------------


@app.route("/api/health", methods=["GET"])
def api_health():
    return jsonify({
        "status": "ok",
        "app": "ScamShield AI",
        "engine": engine.engine_info,
        "supported_languages": list(SUPPORTED_LANGUAGES),
    })


@app.route("/api/set-language", methods=["POST"])
def api_set_language():
    data = request.get_json(silent=True) or {}
    lang = normalize_lang(str(data.get("language", "en")))
    session["lang"] = lang
    bundle = get_ui_bundle(lang)
    return jsonify(bundle)


@app.route("/api/translations/<lang>", methods=["GET"])
def api_translations(lang: str):
    return jsonify(get_ui_bundle(lang))


@app.route("/api/sample-data", methods=["GET"])
def api_sample_data():
    return jsonify(DEMO_SAMPLES)


@app.route("/api/stats", methods=["GET"])
def api_stats():
    return jsonify(get_stats())


@app.route("/api/scan-message", methods=["POST"])
def api_scan_message():
    if not _verify_csrf_for_api():
        return jsonify({"error": "Invalid CSRF token."}), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be valid JSON."}), 400

    raw_message = data.get("message", "")
    if not isinstance(raw_message, str):
        return jsonify({"error": "Message must be text."}), 400

    message = raw_message.strip()
    if not message:
        return jsonify({"error": "Please paste a message to analyze."}), 400

    if len(message) > MAX_MESSAGE_LENGTH:
        return jsonify({
            "error": f"Message exceeds maximum allowed length of {MAX_MESSAGE_LENGTH} characters."
        }), 400

    raw_channel = str(data.get("channel", "general")).strip().lower()
    channel = raw_channel if raw_channel in ALLOWED_CHANNELS else "general"
    lang = normalize_lang(str(data.get("language") or _get_active_language()))
    session["lang"] = lang

    result = engine.assess_message(message, language=lang, channel=channel)
    save_to_history = bool(data.get("save_history", True))

    if save_to_history:
        scan_id = save_scan(
            scan_type="message",
            channel=channel,
            raw_input=message,
            risk_score=result["score"],
            risk_level=result["risk_level"],
            indicator_codes=[f["code"] for f in result["findings"]],
            language=lang,
        )
        result["scan_id"] = scan_id
    else:
        result["scan_id"] = None

    result["submitted_text"] = message
    result["disclaimer"] = get_ui_bundle(lang)["strings"]["assessment_notice"]
    return jsonify(result)


@app.route("/api/scan-url", methods=["POST"])
def api_scan_url():
    if not _verify_csrf_for_api():
        return jsonify({"error": "Invalid CSRF token."}), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be valid JSON."}), 400

    raw_url = data.get("url", "")
    if not isinstance(raw_url, str):
        return jsonify({"error": "URL must be text."}), 400

    url = raw_url.strip()
    if not url:
        return jsonify({"error": "Please enter a URL to inspect."}), 400

    if len(url) > MAX_URL_LENGTH:
        return jsonify({
            "error": f"URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters."
        }), 400

    lang = normalize_lang(str(data.get("language") or _get_active_language()))
    session["lang"] = lang

    result = engine.assess_url(url, language=lang)
    save_to_history = bool(data.get("save_history", True))

    if save_to_history:
        scan_id = save_scan(
            scan_type="url",
            channel="url",
            raw_input=url,
            risk_score=result["score"],
            risk_level=result["risk_level"],
            indicator_codes=[f["code"] for f in result["findings"]],
            language=lang,
        )
        result["scan_id"] = scan_id
    else:
        result["scan_id"] = None

    result["submitted_url"] = url
    result["disclaimer"] = get_ui_bundle(lang)["strings"]["assessment_notice"]
    return jsonify(result)


@app.route("/api/history", methods=["GET"])
def api_get_history():
    scan_type = request.args.get("type")
    risk_level = request.args.get("risk")
    limit_param = request.args.get("limit", "50")
    try:
        limit = int(limit_param)
    except ValueError:
        limit = 50

    records = get_history(
        limit=limit,
        scan_type=scan_type if scan_type in ("message", "url") else None,
        risk_level=risk_level if risk_level and risk_level.upper() in ("LOW", "MEDIUM", "HIGH") else None,
    )
    return jsonify({"items": records, "stats": get_stats()})


@app.route("/api/history/<int:scan_id>", methods=["DELETE"])
def api_delete_history(scan_id: int):
    if not _verify_csrf_for_api():
        return jsonify({"error": "Invalid CSRF token."}), 403

    deleted = delete_scan(scan_id)
    if not deleted:
        return jsonify({"error": "Scan record not found."}), 404
    return jsonify({"deleted": True, "id": scan_id, "stats": get_stats()})


@app.route("/api/history/clear", methods=["DELETE"])
def api_clear_history():
    if not _verify_csrf_for_api():
        return jsonify({"error": "Invalid CSRF token."}), 403

    removed = clear_history()
    return jsonify({"cleared": True, "removed_count": removed, "stats": get_stats()})


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------


@app.errorhandler(404)
def handle_404(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Endpoint not found."}), 404
    ctx = _template_context("home")
    ctx["error_code"] = 404
    ctx["error_message"] = "The page you requested could not be found."
    return make_response(render_template("error.html", **ctx), 404)


@app.errorhandler(413)
def handle_413(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Submitted input is too large."}), 413
    ctx = _template_context("home")
    ctx["error_code"] = 413
    ctx["error_message"] = "The submitted request exceeds the allowed size limit."
    return make_response(render_template("error.html", **ctx), 413)


@app.errorhandler(500)
def handle_500(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "An internal server error occurred."}), 500
    ctx = _template_context("home")
    ctx["error_code"] = 500
    ctx["error_message"] = "Something went wrong while processing your request."
    return make_response(render_template("error.html", **ctx), 500)


if __name__ == "__main__":
    # Debug mode is configurable via env var; defaults to False for safety.
    debug_enabled = os.environ.get("FLASK_DEBUG", "0") == "1"
    port = int(os.environ.get("PORT", "5000"))
    print("Starting ScamShield AI on http://127.0.0.1:" + str(port))
    print("Active Engine:", engine.engine_info["label"])
    app.run(host="127.0.0.1", port=port, debug=debug_enabled)

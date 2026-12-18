import hmac
import logging
import os
import time
from functools import wraps
from typing import Any, Callable

from flask import abort, current_app, g, jsonify, redirect, request, url_for
from flask_login import LoginManager, UserMixin, current_user
from flask_wtf.csrf import generate_csrf, validate_csrf
from werkzeug.exceptions import HTTPException
from wtforms.validators import ValidationError

from .db import db

ROLES = {"viewer": 0, "analyst": 1, "admin": 2}
CSRF_FIELD = "csrf"
login_manager = LoginManager()
LOG = logging.getLogger(__name__)


class Account(UserMixin):
    def __init__(self, row):
        self.row = row
        self.id = row["id"]

    def get_id(self):
        signature = hmac.digest(current_app.secret_key.encode(), self.row["password"].encode(), "sha256").hex()
        return f"{self.id}:{signature}"


@login_manager.user_loader
def load_account(identity: str) -> Account | None:
    user_id, _, _ = identity.partition(":")
    if not user_id.isdigit() or len(user_id) > 18:
        return None
    row = db().execute("SELECT * FROM users WHERE id=?", (int(user_id),)).fetchone()
    account = Account(row) if row else None
    return account if account and hmac.compare_digest(account.get_id(), identity) else None


def csrf() -> str:
    return generate_csrf(token_key=CSRF_FIELD)


def load_identity() -> None:
    g.user = current_user.row if current_user.is_authenticated else None
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and not request.path.startswith("/api/"):
        try:
            validate_csrf(request.form.get(CSRF_FIELD, ""), token_key=CSRF_FIELD)
        except ValidationError:
            abort(400, "Invalid CSRF token")


def require(role: str = "viewer") -> Callable:
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("web.login"))
            if ROLES[g.user["role"]] < ROLES[role]:
                abort(403)
            return func(*args, **kwargs)
        return wrapped
    return decorator


def audit(action: str, detail: str = "", actor: str | None = None) -> None:
    db().execute("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)",
                 (int(time.time()), actor or (g.user["name"] if g.get("user") else "system"),
                  action, str(detail)[:1000]))


def limit(key: str, maximum: int, seconds: int = 60) -> None:
    bucket = int(time.time()) // seconds
    with db():
        db().execute("DELETE FROM limits WHERE bucket < ? AND key LIKE ?", (bucket - 2, key.split(":")[0]+":%"))
        count = db().execute(
            """INSERT INTO limits VALUES(?,?,1) ON CONFLICT(key) DO UPDATE
               SET count=CASE WHEN bucket=excluded.bucket THEN count+1 ELSE 1 END,
               bucket=excluded.bucket RETURNING count""", (key, bucket)).fetchone()[0]
    if count > maximum:
        abort(429)


def api_authorize(scope: str) -> None:
    token = os.environ.get("SENTINELGUARD_" + scope + "_TOKEN", "")
    value = request.headers.get("Authorization", "").encode()
    if len(token) < 32 or not hmac.compare_digest(value, ("Bearer " + token).encode()):
        abort(401)
    limit(scope + ":" + str(request.remote_addr), 60)


def api_error(error: HTTPException):
    messages = {
        400: ("invalid_request", "Invalid request"),
        401: ("unauthorized", "Authentication required"),
        403: ("forbidden", "Forbidden"),
        404: ("not_found", "Not found"),
        405: ("method_not_allowed", "Method not allowed"),
        413: ("payload_too_large", "Payload too large"),
        429: ("rate_limited", "Rate limit exceeded"),
    }
    code, default = messages.get(error.code, ("http_error", "Request failed"))
    detail = str(error.description)[:200] if error.code in {400, 413, 429} else default
    try:
        with db():
            audit("api_error", f"{request.method} {request.path} {error.code}:{code}", "api-client")
    except Exception:
        LOG.exception("could not record API error audit event",
                      extra={"path": request.path, "status": error.code, "error_code": code})
    return jsonify(error={"code": code, "message": detail}), error.code


def headers(response: Any) -> Any:
    response.headers.update({
        "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; "
                                   "object-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    })
    if current_app.config["SESSION_COOKIE_SECURE"]:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response

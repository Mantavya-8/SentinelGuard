import os
import secrets
from datetime import UTC, datetime
from pathlib import Path

from flask import Flask, request
from werkzeug.exceptions import HTTPException

from .config import env_int
from .db import close, migrate
from .security import api_error, csrf, headers, load_identity, login_manager


def create_app(config=None):
    app = Flask(__name__, instance_path=str(Path(os.getenv(
        "SENTINELGUARD_INSTANCE", Path(__file__).resolve().parents[1] / "instance"
    )).resolve()))
    app.config.from_mapping(
        DATABASE=str(Path(app.instance_path) / "sentinel.sqlite3"),
        SECRET_KEY=os.getenv("SENTINELGUARD_SECRET"),
        MAX_CONTENT_LENGTH=env_int("SENTINELGUARD_UPLOAD_MIB", 16, 1, 128) * 1024 * 1024,
        MAX_FORM_MEMORY_SIZE=256 * 1024,
        MAX_FORM_PARTS=12,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("SENTINELGUARD_HTTPS") == "1",
        PERMANENT_SESSION_LIFETIME=3600,
        SESSION_REFRESH_EACH_REQUEST=False,
        TRUSTED_HOSTS=[
            host.strip() for host in os.getenv("SENTINELGUARD_TRUSTED_HOSTS", "127.0.0.1,localhost").split(",")
            if host.strip()
        ],
    )
    app.config.update(config or {})
    if not 1024 <= app.config["MAX_CONTENT_LENGTH"] <= 128 * 1024 * 1024:
        raise ValueError("Upload limit must be between 1 KiB and 128 MiB")
    if not app.secret_key:
        key = Path(app.instance_path) / "session.key"
        key.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(key, os.O_EXCL | os.O_CREAT | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                stream.write(secrets.token_urlsafe(48))
        app.secret_key = key.read_text(encoding="ascii")
        if len(app.secret_key) < 32:
            raise RuntimeError("Invalid instance session key")
    migrate(app.config["DATABASE"])
    app.teardown_appcontext(close)
    @app.errorhandler(HTTPException)
    def handle_http_error(error):
        if request.path.startswith("/api/v1/"):
            return api_error(error)
        return error

    login_manager.init_app(app)
    app.before_request(load_identity)
    app.after_request(headers)
    app.jinja_env.globals["csrf_token"] = csrf
    app.jinja_env.filters["utc"] = lambda s: datetime.fromtimestamp(s, UTC).strftime(
        "%Y-%m-%d %H:%M:%S UTC") if s is not None else "—"
    from .integrations import integrations
    from .maintenance import register_cli
    from .operations import operations
    from .web import web
    app.register_blueprint(web)
    app.register_blueprint(operations)
    app.register_blueprint(integrations)
    register_cli(app)
    return app

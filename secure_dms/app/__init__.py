import os
from flask import Flask, jsonify, send_from_directory
from .config import Config
from . import db as database


def create_app(overrides=None):
    Config.load_secrets()
    app = Flask(__name__)
    app.config.from_object(Config)
    if overrides:
        app.config.update(overrides)
    os.makedirs(os.path.dirname(app.config["DATABASE"]), exist_ok=True)
    os.makedirs(app.config["STORAGE_DIR"], exist_ok=True)
    app.teardown_appcontext(database.close_db)
    with app.app_context():
        database.init_db()
    from .security import init_security
    init_security(app)

    from . import auth
    app.register_blueprint(auth.bp)
    from . import documents
    app.register_blueprint(documents.bp)
    from . import admin
    app.register_blueprint(admin.bp)

    @app.after_request
    def security_headers(resp):
        h = resp.headers
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Cache-Control"] = "no-store"
        h["Referrer-Policy"] = "no-referrer"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-origin"
        h["Content-Security-Policy"] = ("default-src 'self'; script-src 'self'; style-src 'self'; "
                                       "img-src 'self' data:; object-src 'none'; base-uri 'none'; "
                                       "frame-ancestors 'none'; form-action 'self'")
        if app.config["SESSION_COOKIE_SECURE"]:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    @app.get("/")
    def index():
        return send_from_directory(app.static_folder, "index.html")

    @app.errorhandler(413)
    def too_large(_):
        return jsonify(error="File too large"), 413

    @app.get("/healthz")
    def health():
        return jsonify(status="ok")

    return app

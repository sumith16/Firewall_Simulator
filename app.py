import os

from flask import Flask

from backend.routes import register_routes
from backend.utils import initialize_database


def create_app():
    app = Flask(
        __name__,
        static_folder="frontend",
        static_url_path="/static",
    )
    app.secret_key = os.environ.get("FIREWALL_SECRET_KEY") or os.urandom(32)
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,
    )
    app.json.sort_keys = False

    initialize_database()
    register_routes(app)
    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)

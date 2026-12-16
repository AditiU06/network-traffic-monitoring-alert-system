"""Flask application factory for the E4 REST API and Web Dashboard."""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Optional, Union

from flask import Flask, Response, send_from_directory

from .errors import register_error_handlers
from .pipeline_runner import DemoProcessor, PipelineRunner
from .routes import bp
from .security import LoginLimiter

STATIC = Path(__file__).with_name("static")


def create_app(
    service: Any,
    log_dir: Union[str, Path] = "logs",
    processor: Optional[Union[PipelineRunner, str]] = None,
    session_hours: int = 8,
) -> Flask:
    """Create the Flask app. ``service`` is E3 DataManagementService; ``processor`` defaults to PipelineCoordinator."""
    app = Flask(__name__, static_folder=None)
    if processor is None:
        # Require production PipelineCoordinator by default; do NOT silently mask with DemoProcessor
        import sys
        _workspace_root = Path(__file__).resolve().parents[4]
        if _workspace_root.exists() and str(_workspace_root) not in sys.path:
            sys.path.insert(0, str(_workspace_root))
        from integration.orchestration import PipelineCoordinator
        processor = PipelineCoordinator(service)
    elif processor == "demo":
        processor = DemoProcessor(service)

    app.config.update(
        E3=service,
        LOG_DIR=Path(log_dir),
        SESSION_HOURS=session_hours,
        PROCESSOR=processor,
        LIMITER=LoginLimiter(),
        MAX_CONTENT_LENGTH=256 * 1024 * 1024,   # Support log uploads up to 256MB
    )
    app.json.sort_keys = False                  # keep severity order CRITICAL, HIGH, MEDIUM, LOW
    Path(log_dir).mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO)
    register_error_handlers(app)
    app.register_blueprint(bp)

    @app.get("/")
    def index() -> Response:
        return send_from_directory(STATIC, "index.html")

    @app.get("/static/<path:name>")
    def static_files(name: str) -> Response:
        return send_from_directory(STATIC, name)

    @app.after_request
    def headers(resp: Response) -> Response:
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:"
        if resp.mimetype == "application/json":
            resp.headers["Cache-Control"] = "no-store"
        return resp

    return app

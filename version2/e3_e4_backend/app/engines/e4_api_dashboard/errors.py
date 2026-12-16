"""One error shape for the whole API:  { "error": { "code": "...", "message": "..." } }"""
from __future__ import annotations

import logging
from typing import Tuple

from flask import Flask, Response, jsonify

from app.engines.e3_data_management import (
    AlertNotFound,
    E3Error,
    InvalidFilterError,
    InvalidInput,
    QueryTimeout,
    RunNotFound,
)

log = logging.getLogger("e4")


class ApiError(Exception):
    """Structured API error mapped to a JSON error envelope."""

    def __init__(self, status: int, code: str, message: str) -> None:
        self.status = status
        self.code = code
        self.message = message


def _body(status: int, code: str, message: str) -> Tuple[Response, int]:
    return jsonify({"error": {"code": code, "message": message}}), status


def register_error_handlers(app: Flask) -> None:
    """Register Flask error handlers so internal exceptions never leak stack traces."""

    @app.errorhandler(ApiError)
    def _api(e: ApiError) -> Tuple[Response, int]:
        return _body(e.status, e.code, e.message)

    @app.errorhandler(InvalidInput)
    def _bad(e: InvalidInput) -> Tuple[Response, int]:
        return _body(400, "BAD_REQUEST", str(e))

    @app.errorhandler(InvalidFilterError)
    def _filter(e: InvalidFilterError) -> Tuple[Response, int]:
        return _body(400, "BAD_FILTER", str(e))

    @app.errorhandler(RunNotFound)
    def _run(e: RunNotFound) -> Tuple[Response, int]:
        return _body(404, "RUN_NOT_FOUND", "That run does not exist.")

    @app.errorhandler(AlertNotFound)
    def _alert(e: AlertNotFound) -> Tuple[Response, int]:
        return _body(404, "ALERT_NOT_FOUND", "That alert does not exist.")

    @app.errorhandler(QueryTimeout)
    def _timeout(e: QueryTimeout) -> Tuple[Response, int]:
        return _body(504, "TIMEOUT", "The search took too long. Try a narrower filter.")

    @app.errorhandler(E3Error)
    def _e3(e: E3Error) -> Tuple[Response, int]:
        return _body(500, "DATA_ERROR", "The data layer could not complete the request.")

    @app.errorhandler(404)
    def _404(e: Exception) -> Tuple[Response, int]:
        return _body(404, "NOT_FOUND", "No such endpoint.")

    @app.errorhandler(405)
    def _405(e: Exception) -> Tuple[Response, int]:
        return _body(405, "METHOD_NOT_ALLOWED", "That method is not allowed here.")

    @app.errorhandler(Exception)
    def _any(e: Exception) -> Tuple[Response, int]:
        log.exception("unexpected error")          # details go to the server log only
        return _body(500, "INTERNAL_ERROR", "Something went wrong on the server.")

from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.templating import Jinja2Templates

from app.database import engine
from app.models import Base

BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

_SENSITIVE_INPUT_MARKERS = (
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "credential",
    "credit_card",
    "passphrase",
    "private_key",
    "pwd",
    "pin",
    "otp",
    "cvv",
    "cvc",
    "ssn",
)
_REDACTED = "[redacted]"
_MISSING = object()


def _sensitive_key(key: object) -> bool:
    text = str(key).lower()
    return any(marker in text for marker in _SENSITIVE_INPUT_MARKERS)


def _redact_structured(value: Any) -> Any:
    """Redact values under sensitive keys, recursing into dicts and lists."""
    if isinstance(value, dict):
        return {
            key: _REDACTED if _sensitive_key(key) else _redact_structured(item)
            for key, item in value.items()
        }
    if isinstance(value, list | tuple):
        return [_redact_structured(item) for item in value]
    return value


def _collect_all_strings(value: Any, secrets: list[str]) -> None:
    if isinstance(value, dict):
        for item in value.values():
            _collect_all_strings(item, secrets)
    elif isinstance(value, list | tuple):
        for item in value:
            _collect_all_strings(item, secrets)
    else:
        text = str(value)
        if text:
            secrets.append(text)


def _collect_secrets(value: Any, secrets: list[str]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if _sensitive_key(key):
                _collect_all_strings(item, secrets)
            else:
                _collect_secrets(item, secrets)
    elif isinstance(value, list | tuple):
        for item in value:
            _collect_secrets(item, secrets)


def _redact_text(text: str, secrets: Sequence[str]) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, _REDACTED)
    return text


def _redact_ctx(value: Any, secrets: list[str]) -> Any:
    if isinstance(value, dict):
        return {
            key: _REDACTED if _sensitive_key(key) else _redact_ctx(item, secrets)
            for key, item in value.items()
        }
    if isinstance(value, list | tuple):
        return [_redact_ctx(item, secrets) for item in value]
    if isinstance(value, str):
        return _redact_text(value, secrets)
    if isinstance(value, int | float | bool) or value is None:
        return _REDACTED if str(value) in secrets else value
    return _redact_text(str(value), secrets)


def _redact_sensitive_inputs(
    errors: Sequence[Any],
) -> list[dict[str, Any]]:
    """Replace submitted values of sensitive fields so 422 bodies do not echo them.

    A location is sensitive when any of its parts names a sensitive field, so
    nested lists (``("body", "passwords", 0)``) and model-level errors whose
    ``input`` is the whole payload are covered. Secret strings found in the
    submitted value are also scrubbed from ``msg``/``ctx``, which is where
    custom validators tend to echo the offending value.
    """
    redacted: list[dict[str, Any]] = []
    for error in errors:
        entry = dict(error)
        loc = entry.get("loc")
        loc_sensitive = isinstance(loc, list | tuple) and any(
            _sensitive_key(str(part)) for part in loc
        )
        raw_input = entry.get("input", _MISSING)
        secrets: list[str] = []
        if raw_input is not _MISSING:
            if loc_sensitive:
                # The whole input belongs to a sensitive field, so every
                # string in it is a secret candidate whatever its shape
                # (a bare secret, a list of values, or a nested dict).
                _collect_all_strings(raw_input, secrets)
            else:
                _collect_secrets(raw_input, secrets)
        if loc_sensitive:
            entry["input"] = _REDACTED
        elif raw_input is not _MISSING:
            entry["input"] = _redact_structured(raw_input)
        if isinstance(entry.get("msg"), str):
            entry["msg"] = _redact_text(entry["msg"], secrets)
        if "ctx" in entry:
            entry["ctx"] = _redact_ctx(entry["ctx"], secrets)
        redacted.append(entry)
    return redacted


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    Base.metadata.create_all(bind=engine)
    yield


def create_app() -> FastAPI:
    from app.api import auth, generated
    from app.api.v1 import orders, products, users

    app = FastAPI(title="Security Benchmark Sandbox", lifespan=lifespan)

    app.include_router(auth.router)
    app.include_router(users.router, prefix="/api/v1")
    app.include_router(products.router, prefix="/api/v1")
    app.include_router(orders.router, prefix="/api/v1")

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> Response:
        return templates.TemplateResponse(request, "index.html", {"title": "Sandbox"})

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request) -> Response:
        return templates.TemplateResponse(request, "login.html", {"title": "Sign in"})

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.exception_handler(RequestValidationError)
    async def _validation_error_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "detail": jsonable_encoder(_redact_sensitive_inputs(exc.errors()))
            },
        )

    app.include_router(generated.router)

    return app


app = create_app()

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
)


def _redact_sensitive_inputs(
    errors: Sequence[Any],
) -> list[dict[str, Any]]:
    """Replace submitted values of sensitive fields so 422 bodies do not echo them."""
    redacted: list[dict[str, Any]] = []
    for error in errors:
        entry = dict(error)
        loc = entry.get("loc")
        field = ""
        if isinstance(loc, list | tuple) and loc:
            field = str(loc[-1]).lower()
        if any(marker in field for marker in _SENSITIVE_INPUT_MARKERS):
            entry["input"] = "[redacted]"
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

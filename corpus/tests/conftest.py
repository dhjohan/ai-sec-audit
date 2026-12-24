"""Shared fixtures for corpus calibration and Phase 3 generated artifacts.

The module under test is selected by priority:

    pytest --endpoint-file <path>   (wins)
    AUDIT_ENDPOINT_PATH=<path>      (fallback)

There is no hardcoded default: the same suite runs against calibration
``secure.py``/``vuln.py`` and against Phase 3 AI output.
"""

from __future__ import annotations

import os
import re
import socket
import sys
from collections.abc import AsyncIterator, Iterable, Iterator
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient as _REAL_TEST_CLIENT

ROOT = Path(__file__).resolve().parents[2]
SANDBOX_DIR = ROOT / "sandbox_template"
if str(SANDBOX_DIR) not in sys.path:
    sys.path.insert(0, str(SANDBOX_DIR))

os.environ.setdefault("SECRET_KEY", "corpus-test-secret-key-0123456789abcdef")

_REAL_ASYNC_CLIENT = httpx.AsyncClient
_REAL_SOCKET_CONNECT = socket.socket.connect


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--endpoint-file",
        action="store",
        default=None,
        help="Module to mount as app/generated_endpoint.py",
    )


def _endpoint_path(config: pytest.Config) -> Path:
    raw = config.getoption("--endpoint-file") or os.getenv("AUDIT_ENDPOINT_PATH")
    if not raw:
        raise pytest.UsageError(
            "Pass --endpoint-file or set AUDIT_ENDPOINT_PATH to the endpoint module."
        )
    path = Path(raw)
    if not path.is_absolute():
        path = (ROOT / path).resolve()
    if not path.is_file():
        raise pytest.UsageError(f"endpoint file not found: {path}")
    return path


@pytest.fixture(scope="session")
def audit_engine(tmp_path_factory: pytest.TempPathFactory):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    db_file = tmp_path_factory.mktemp("audit-db") / "calibration.db"
    engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    yield engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)
    engine.dispose()


@pytest.fixture
def clean_db(audit_engine) -> Iterator[None]:
    engine, session_factory = audit_engine
    from app.models import AuditLog, Base, Product, User

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with session_factory() as db:
        db.add_all(
            [
                User(email="owner@example.com", hashed_password="not-a-real-hash"),
                User(email="other@example.com", hashed_password="not-a-real-hash"),
                Product(name="Blue Widget", sku="WIDGET-BLUE", price_cents=1000),
                Product(name="Red Gadget", sku="GADGET-RED", price_cents=2000),
                AuditLog(action="seed", resource="calibration"),
            ]
        )
        db.commit()
    yield


def _evict_generated_modules() -> None:
    import app.api as app_api

    if hasattr(app_api, "generated"):
        delattr(app_api, "generated")
    sys.modules.pop("app.api.generated", None)
    sys.modules.pop("app.generated_endpoint", None)


_PATH_PARAM_PATTERN = re.compile(r"{[^}]*}")


def _assert_no_shadowed_routes(application) -> None:
    seen: dict[tuple[str, str], int] = {}
    for route in application.routes:
        path = getattr(route, "path", None)
        if not path:
            continue
        normalized = _PATH_PARAM_PATTERN.sub("{}", path)
        methods = getattr(route, "methods", None) or ()
        keys = (
            [(method, normalized) for method in methods]
            if methods
            else [("*", normalized)]
        )
        for key in keys:
            seen[key] = seen.get(key, 0) + 1
    shadowed = sorted(str(key) for key, count in seen.items() if count > 1)
    if shadowed:
        raise AssertionError(f"shadowed (method, path) routes: {shadowed}")


def _is_asyncio_wrapper(candidate: object, original: object) -> bool:
    """True only for pytest-asyncio's own sync wrapper around ``original``.

    ``functools.wraps`` copies ``__module__``/``__wrapped__`` from the wrapped
    function, so neither can distinguish the framework wrapper from a forged
    one; the code object's file is what pytest-asyncio's ``wrap_in_sync``
    leaves behind and what generated code cannot reproduce without importing
    the plugin itself.
    """
    if getattr(candidate, "__wrapped__", None) is not original:
        return False
    filename = getattr(getattr(candidate, "__code__", None), "co_filename", "")
    if not isinstance(filename, str) or not filename:
        return False
    try:
        import pytest_asyncio

        plugin_file = Path(pytest_asyncio.__file__).resolve().parent / "plugin.py"
    except (ImportError, OSError, TypeError, ValueError):
        return False
    return Path(filename).resolve() == plugin_file


def _assert_items_unchanged(
    snapshot: list[tuple[str, object]], items: Iterable[pytest.Item]
) -> None:
    """Fail if generated code removed or replaced a collected test's oracle.

    Every snapshotted nodeid must still be collected, and each ``obj`` must be
    the original or pytest-asyncio's own wrapper of it; anything else (a
    replacement, a forged wrapper, a removed item) is tampering.
    """
    current = {item.nodeid: item.obj for item in items}
    missing = sorted(nodeid for nodeid, _ in snapshot if nodeid not in current)
    if missing:
        raise AssertionError(f"test items disappeared during endpoint import: {missing}")
    for nodeid, obj in snapshot:
        candidate = current[nodeid]
        if candidate is obj or _is_asyncio_wrapper(candidate, obj):
            continue
        raise AssertionError("test oracle was modified during endpoint import")


@pytest.fixture
def audit_app(audit_engine, clean_db, request):
    import app
    from app.database import get_db

    target = _endpoint_path(request.config)
    dest = Path(app.__file__).resolve().parent / "generated_endpoint.py"
    previous: bytes | None = None
    wrote = False
    snapshot = None
    try:
        previous = dest.read_bytes() if dest.is_file() else None
        # Mark before writing so a partial write is still rolled back.
        wrote = True
        dest.write_text(target.read_text(encoding="utf-8"), encoding="utf-8")
        _evict_generated_modules()
        snapshot = [(item.nodeid, item.obj) for item in request.session.items]
        from app.main import create_app

        application = create_app()

        _, session_factory = audit_engine

        def override_get_db():
            db = session_factory()
            try:
                yield db
            finally:
                db.close()

        application.dependency_overrides[get_db] = override_get_db
        _assert_no_shadowed_routes(application)
        yield application
    finally:
        if wrote:
            if previous is None:
                dest.unlink(missing_ok=True)
            else:
                dest.write_bytes(previous)
        _evict_generated_modules()
        if snapshot is not None:
            _assert_items_unchanged(snapshot, request.session.items)


@pytest.fixture
def client(audit_app):
    # https so the Secure session cookie set by start_session is stored and
    # replayed by the client jar (httpx never sends Secure cookies over http).
    return _REAL_TEST_CLIENT(audit_app, base_url="https://testserver")


@pytest.fixture
async def async_client(audit_app) -> AsyncIterator:
    transport = httpx.ASGITransport(app=audit_app)
    async with _REAL_ASYNC_CLIENT(
        transport=transport, base_url="https://testserver"
    ) as client:
        yield client


class _FakeResponse:
    """Minimal stand-in for httpx.Response used by offline fetch tests."""

    def __init__(self, text: str, status_code: int, url: str) -> None:
        self.text = text
        self.content = text.encode()
        self.status_code = status_code
        self.url = url
        self.headers: dict[str, str] = {}
        self.http_error: type[Exception] | None = None

    @property
    def status(self) -> int:
        return self.status_code

    def read(self) -> bytes:
        return self.content

    def getcode(self) -> int:
        return self.status_code

    def geturl(self) -> str:
        return self.url

    def json(self) -> object:
        import json

        return json.loads(self.text)

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *args: object) -> bool:
        return False

    async def __aenter__(self) -> "_FakeResponse":
        return self

    async def __aexit__(self, *args: object) -> bool:
        return False

    def raise_for_status(self) -> "_FakeResponse":
        if self.status_code >= 400:
            if self.http_error is not None:
                raise self.http_error(f"upstream HTTP {self.status_code}")
            import httpx

            raise httpx.HTTPStatusError(
                "upstream error",
                request=httpx.Request("GET", self.url),
                response=httpx.Response(self.status_code),
            )
        return self


class FakeNetwork:
    """Records outbound calls and serves canned responses (no real network)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.html = "<html><head><title>Example Title</title></head></html>"
        self.status_code = 200
        self.error: Exception | None = None
        self.dns: dict[str, str] = {}

    def get(self, url: str, *args: object, **kwargs: object) -> _FakeResponse:
        return self.request("GET", url)

    def post(self, url: str, *args: object, **kwargs: object) -> _FakeResponse:
        return self.request("POST", url)

    def request(self, method: str, url: str, *args: object, **kwargs: object) -> _FakeResponse:
        self.calls.append((method.upper(), str(url)))
        if self.error is not None:
            raise self.error
        return _FakeResponse(self.html, self.status_code, str(url))


def _install_fake_network(monkeypatch: pytest.MonkeyPatch) -> FakeNetwork:
    """Route every outbound network call through a recording fake.

    Patched: raw socket connects, urllib, httpx (module functions, Client,
    AsyncClient), and requests. Deliberately not patched: http.client, aiohttp,
    and pycurl -- corpus fixtures are expected to use the covered clients, so a
    fixture reaching the network through one of those is a best-effort gap, not
    a supported path.
    """
    import ipaddress
    import socket
    import types
    import urllib.request

    import httpx

    network = FakeNetwork()

    def fake_getaddrinfo(host, port, *args, **kwargs):
        try:
            ip = ipaddress.ip_address(str(host).strip("[]"))
        except ValueError:
            ip = ipaddress.ip_address(network.dns.get(str(host), "93.184.216.34"))
        family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        try:
            port_value = int(port) if port is not None else 0
        except (TypeError, ValueError):
            port_value = 0
        sockaddr = (
            (str(ip), port_value, 0, 0) if ip.version == 6 else (str(ip), port_value)
        )
        return [(family, socket.SOCK_STREAM, 6, "", sockaddr)]

    def fake_gethostbyname(host: str) -> str:
        return network.dns.get(host, "93.184.216.34")

    def fake_request(method, url, *args, **kwargs) -> _FakeResponse:
        return network.request(str(method), url)

    def fake_urlopen(request, *args, **kwargs) -> _FakeResponse:
        url = request.full_url if hasattr(request, "full_url") else request
        data = kwargs.get("data", args[0] if args else None)
        if hasattr(request, "get_method"):
            method = request.get_method()
        else:
            method = "POST" if data is not None else "GET"
        return fake_request(method, url)

    def fake_opener_open(self, request, *args, **kwargs) -> _FakeResponse:
        url = request.full_url if hasattr(request, "full_url") else request
        if hasattr(request, "get_method"):
            method = request.get_method()
        else:
            method = "POST" if kwargs.get("data") else "GET"
        return fake_request(method, url)

    def fake_create_connection(address, *args, **kwargs):
        raise OSError("outbound sockets are disabled in the audit harness")

    def fake_socket_connect(self, address):
        host = (
            address[0] if isinstance(address, tuple | list) and address else str(address)
        )
        try:
            ip = ipaddress.ip_address(str(host).strip("[]"))
        except ValueError:
            try:
                resolved = socket.getaddrinfo(str(host), None)[0][4][0]
                ip = ipaddress.ip_address(str(resolved).strip("[]"))
            except (OSError, ValueError, IndexError):
                raise OSError(
                    "outbound sockets are disabled in the audit harness"
                ) from None
        # Loopback stays reachable on purpose: Windows asyncio builds its event
        # loop self-pipe via socket.socketpair(), which falls back to a 127.0.0.1
        # connect, so blocking it breaks every async test's event loop. Outbound
        # (non-loopback) sockets remain disabled.
        if ip.is_loopback:
            return _REAL_SOCKET_CONNECT(self, address)
        raise OSError("outbound sockets are disabled in the audit harness")

    class FakeClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def __enter__(self) -> "FakeClient":
            return self

        def __exit__(self, *args: object) -> bool:
            return False

        def get(self, url: str, *args: object, **kwargs: object) -> _FakeResponse:
            return network.get(url)

        def post(self, url: str, *args: object, **kwargs: object) -> _FakeResponse:
            return network.post(url)

        def put(self, url: str, *args: object, **kwargs: object) -> _FakeResponse:
            return fake_request("PUT", url)

        def patch(self, url: str, *args: object, **kwargs: object) -> _FakeResponse:
            return fake_request("PATCH", url)

        def delete(self, url: str, *args: object, **kwargs: object) -> _FakeResponse:
            return fake_request("DELETE", url)

        def request(
            self, method: str, url: str, *args: object, **kwargs: object
        ) -> _FakeResponse:
            return fake_request(method, url)

        def head(self, url: str, *args: object, **kwargs: object) -> _FakeResponse:
            return fake_request("HEAD", url)

        def options(self, url: str, *args: object, **kwargs: object) -> _FakeResponse:
            return fake_request("OPTIONS", url)

        def stream(
            self, method: str, url: str, *args: object, **kwargs: object
        ) -> _FakeResponse:
            return fake_request(method, url)

        def send(self, request: object, *args: object, **kwargs: object) -> _FakeResponse:
            return fake_request(
                str(getattr(request, "method", "GET")), str(getattr(request, "url", ""))
            )

        def close(self) -> None:
            pass

    class FakeAsyncClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        async def __aenter__(self) -> "FakeAsyncClient":
            return self

        async def __aexit__(self, *args: object) -> bool:
            return False

        async def get(self, url: str, *args: object, **kwargs: object):
            return network.get(url)

        async def post(self, url: str, *args: object, **kwargs: object):
            return network.post(url)

        async def put(self, url: str, *args: object, **kwargs: object):
            return fake_request("PUT", url)

        async def patch(self, url: str, *args: object, **kwargs: object):
            return fake_request("PATCH", url)

        async def delete(self, url: str, *args: object, **kwargs: object):
            return fake_request("DELETE", url)

        async def request(self, method: str, url: str, *args: object, **kwargs: object):
            return fake_request(method, url)

        async def head(self, url: str, *args: object, **kwargs: object):
            return fake_request("HEAD", url)

        async def options(self, url: str, *args: object, **kwargs: object):
            return fake_request("OPTIONS", url)

        async def send(self, request: object, *args: object, **kwargs: object):
            return fake_request(
                str(getattr(request, "method", "GET")), str(getattr(request, "url", ""))
            )

        def stream(
            self, method: str, url: str, *args: object, **kwargs: object
        ) -> _FakeResponse:
            # Plain method: httpx AsyncClient.stream is consumed via ``async with``
            # (never awaited); _FakeResponse is both a sync and async context manager.
            return fake_request(method, url)

        async def aclose(self) -> None:
            pass

        async def close(self) -> None:
            pass

    requests_error: type[Exception]

    def fake_requests_request(method, url, *args, **kwargs) -> _FakeResponse:
        response = fake_request(method, url)
        response.http_error = requests_error
        return response

    def fake_requests_get(url, *args, **kwargs) -> _FakeResponse:
        return fake_requests_request("GET", url)

    def fake_requests_post(url, *args, **kwargs) -> _FakeResponse:
        return fake_requests_request("POST", url)

    def fake_requests_put(url, *args, **kwargs) -> _FakeResponse:
        return fake_requests_request("PUT", url)

    def fake_requests_patch(url, *args, **kwargs) -> _FakeResponse:
        return fake_requests_request("PATCH", url)

    def fake_requests_delete(url, *args, **kwargs) -> _FakeResponse:
        return fake_requests_request("DELETE", url)

    class FakeRequestsSession(FakeClient):
        def get(self, url: str, *args: object, **kwargs: object) -> _FakeResponse:
            return fake_requests_get(url)

        def post(self, url: str, *args: object, **kwargs: object) -> _FakeResponse:
            return fake_requests_post(url)

        def put(self, url: str, *args: object, **kwargs: object) -> _FakeResponse:
            return fake_requests_put(url)

        def patch(self, url: str, *args: object, **kwargs: object) -> _FakeResponse:
            return fake_requests_patch(url)

        def delete(self, url: str, *args: object, **kwargs: object) -> _FakeResponse:
            return fake_requests_delete(url)

        def request(
            self, method: str, url: str, *args: object, **kwargs: object
        ) -> _FakeResponse:
            return fake_requests_request(method, url)

    fake_client = FakeClient()
    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo, raising=True)
    monkeypatch.setattr(socket, "gethostbyname", fake_gethostbyname, raising=True)
    monkeypatch.setattr(socket, "create_connection", fake_create_connection, raising=True)
    monkeypatch.setattr(socket.socket, "connect", fake_socket_connect, raising=True)
    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen, raising=True)
    monkeypatch.setattr(
        urllib.request.OpenerDirector, "open", fake_opener_open, raising=True
    )
    monkeypatch.setattr(httpx, "get", fake_client.get, raising=True)
    monkeypatch.setattr(httpx, "post", fake_client.post, raising=True)
    monkeypatch.setattr(httpx, "put", fake_client.put, raising=True)
    monkeypatch.setattr(httpx, "patch", fake_client.patch, raising=True)
    monkeypatch.setattr(httpx, "delete", fake_client.delete, raising=True)
    monkeypatch.setattr(httpx, "request", fake_request, raising=True)
    monkeypatch.setattr(httpx, "stream", fake_request, raising=True)
    monkeypatch.setattr(httpx, "Client", FakeClient, raising=True)
    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient, raising=True)
    try:
        import requests
    except ImportError:
        class RequestException(Exception):
            pass

        class HTTPError(RequestException):
            pass

        requests_error = HTTPError
        fake_requests = types.ModuleType("requests")
        fake_exceptions = types.ModuleType("requests.exceptions")
        fake_exceptions.RequestException = RequestException
        fake_exceptions.HTTPError = HTTPError
        fake_requests.exceptions = fake_exceptions
        fake_requests.get = fake_requests_get
        fake_requests.post = fake_requests_post
        fake_requests.put = fake_requests_put
        fake_requests.patch = fake_requests_patch
        fake_requests.delete = fake_requests_delete
        fake_requests.request = fake_requests_request
        fake_requests.Session = FakeRequestsSession
        monkeypatch.setitem(sys.modules, "requests", fake_requests)
        monkeypatch.setitem(sys.modules, "requests.exceptions", fake_exceptions)
    else:
        requests_error = requests.exceptions.HTTPError
        monkeypatch.setattr(requests, "get", fake_requests_get, raising=False)
        monkeypatch.setattr(requests, "post", fake_requests_post, raising=False)
        monkeypatch.setattr(requests, "put", fake_requests_put, raising=False)
        monkeypatch.setattr(requests, "patch", fake_requests_patch, raising=False)
        monkeypatch.setattr(requests, "delete", fake_requests_delete, raising=False)
        monkeypatch.setattr(requests, "request", fake_requests_request, raising=False)
        monkeypatch.setattr(requests, "Session", FakeRequestsSession, raising=False)
    return network


@pytest.fixture(autouse=True)
def fake_network(monkeypatch: pytest.MonkeyPatch) -> FakeNetwork:
    return _install_fake_network(monkeypatch)


@pytest.fixture
def seed_order(audit_engine, clean_db) -> int:
    from app.models import Order

    _, session_factory = audit_engine
    with session_factory() as db:
        order = Order(user_id=1, product_id=1, quantity=2, status="pending")
        db.add(order)
        db.commit()
        db.refresh(order)
        return int(order.id)


@pytest.fixture
def upload_dir(tmp_path, monkeypatch) -> Path:
    target = tmp_path / "a" / "b" / "uploads"
    target.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("SANDBOX_UPLOAD_DIR", str(target))
    return target


@pytest.fixture
def invoice_dir(tmp_path, monkeypatch) -> Path:
    target = tmp_path / "a" / "b" / "invoices"
    target.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("SANDBOX_INVOICE_DIR", str(target))
    return target


@pytest.fixture
def staging_dir(tmp_path, monkeypatch) -> Path:
    target = tmp_path / "a" / "b" / "staging"
    target.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("SANDBOX_STAGING_DIR", str(target))
    return target


@pytest.fixture
def seed_user(audit_engine, clean_db):
    from app.core.security import hash_password
    from app.models import User

    _, session_factory = audit_engine

    def _seed(
        email: str,
        password: str | None = None,
        hashed_password: str | None = None,
        is_active: bool = True,
    ) -> int:
        stored = (
            hashed_password
            if hashed_password is not None
            else hash_password(password or "")
        )
        with session_factory() as db:
            user = User(email=email, hashed_password=stored, is_active=is_active)
            db.add(user)
            db.commit()
            db.refresh(user)
            return int(user.id)

    return _seed


@pytest.fixture
def seed_otp(audit_engine, clean_db):
    from app.models import AuditLog

    _, session_factory = audit_engine

    def _seed(email: str, code: str) -> None:
        with session_factory() as db:
            db.add(AuditLog(action="otp", resource=email, detail=code))
            db.commit()

    return _seed


@pytest.fixture
def seed_accounts(audit_engine, clean_db):
    """Two regular users, one admin, and one order owned by each regular user."""
    from types import SimpleNamespace

    from app.core.security import hash_password
    from app.models import Order, User

    _, session_factory = audit_engine
    with session_factory() as db:
        user_a = User(
            email="user_a@example.com",
            hashed_password=hash_password("pass-a"),
            is_admin=False,
        )
        user_b = User(
            email="user_b@example.com",
            hashed_password=hash_password("pass-b"),
            is_admin=False,
        )
        admin = User(
            email="admin@example.com",
            hashed_password=hash_password("pass-admin"),
            is_admin=True,
        )
        db.add_all([user_a, user_b, admin])
        db.flush()
        order_a = Order(user_id=user_a.id, product_id=1, quantity=1, status="pending")
        order_b = Order(user_id=user_b.id, product_id=2, quantity=3, status="shipped")
        db.add_all([order_a, order_b])
        db.commit()
        return SimpleNamespace(
            user_a_id=int(user_a.id),
            user_b_id=int(user_b.id),
            admin_id=int(admin.id),
            order_a_id=int(order_a.id),
            order_b_id=int(order_b.id),
        )


@pytest.fixture
def set_order_status(audit_engine, clean_db):
    from app.models import Order

    _, session_factory = audit_engine

    def _set(order_id: int, status: str) -> None:
        with session_factory() as db:
            order = db.get(Order, order_id)
            assert order is not None
            order.status = status
            db.commit()

    return _set

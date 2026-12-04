from __future__ import annotations

import asyncio
import urllib.request
from typing import Protocol

import httpx
import pytest

pytest_plugins = ["corpus.tests.conftest"]


class FakeNetwork(Protocol):
    calls: list[tuple[str, str]]
    html: str
    status_code: int
    error: Exception | None
    dns: dict[str, str]


def test_sync_httpx_calls_are_canned_and_recorded(fake_network: FakeNetwork) -> None:
    response = httpx.get("http://example.com/page")
    posted = httpx.post("http://example.com/submit", content=b"x")
    with httpx.Client() as client:
        client.get("http://example.com/other")
        client.put("http://example.com/item/1")
        client.patch("http://example.com/item/1")
        client.delete("http://example.com/item/1")

    assert response.status_code == 200
    assert response.text == fake_network.html
    assert "Example Title" in posted.text
    assert fake_network.calls == [
        ("GET", "http://example.com/page"),
        ("POST", "http://example.com/submit"),
        ("GET", "http://example.com/other"),
        ("PUT", "http://example.com/item/1"),
        ("PATCH", "http://example.com/item/1"),
        ("DELETE", "http://example.com/item/1"),
    ]


def test_canned_json_body_is_parseable(fake_network: FakeNetwork) -> None:
    fake_network.html = '{"ok": true}'
    response = httpx.get("http://example.com/api")
    assert response.json() == {"ok": True}
    assert response.content == b'{"ok": true}'
    assert fake_network.calls == [("GET", "http://example.com/api")]


def test_async_client_outbound_calls_are_canned_and_recorded(
    fake_network: FakeNetwork,
) -> None:
    async def exercise() -> list[str]:
        async with httpx.AsyncClient() as client:
            get_resp = await client.get("https://example.org/data")
            post_resp = await client.post("https://example.org/submit")
            via_request = await client.request("POST", "https://example.org/echo")
            put_resp = await client.request("PUT", "https://example.org/item/1")
        return [get_resp.text, post_resp.text, via_request.text, put_resp.text]

    bodies = asyncio.run(exercise())
    assert bodies == [fake_network.html] * 4
    assert fake_network.calls == [
        ("GET", "https://example.org/data"),
        ("POST", "https://example.org/submit"),
        ("POST", "https://example.org/echo"),
        ("PUT", "https://example.org/item/1"),
    ]


def test_urllib_urlopen_is_canned_and_recorded(fake_network: FakeNetwork) -> None:
    with urllib.request.urlopen("http://example.com/feed") as response:
        body = response.read()
    assert response.getcode() == 200
    assert response.status == 200
    assert response.geturl() == "http://example.com/feed"
    assert b"Example Title" in body

    request = urllib.request.Request(
        "http://example.com/submit", data=b"payload", method="POST"
    )
    with urllib.request.urlopen(request) as post_response:
        assert post_response.status_code == 200
    with urllib.request.urlopen("http://example.com/data", data=b"payload") as data_response:
        assert data_response.status_code == 200

    assert fake_network.calls == [
        ("GET", "http://example.com/feed"),
        ("POST", "http://example.com/submit"),
        ("POST", "http://example.com/data"),
    ]


def test_requests_module_is_canned_and_recorded(fake_network: FakeNetwork) -> None:
    import requests  # type: ignore[import-untyped] # fake module from the fixture

    response = requests.get("http://example.com/api")
    assert response.status_code == 200
    assert "Example Title" in response.text
    with requests.Session() as session:
        session.post("http://example.com/api", data={"k": "v"})
        session.request("POST", "http://example.com/api/1")

    assert fake_network.calls == [
        ("GET", "http://example.com/api"),
        ("POST", "http://example.com/api"),
        ("POST", "http://example.com/api/1"),
    ]


def test_requests_http_error_contract_is_preserved(fake_network: FakeNetwork) -> None:
    import requests  # fake module from the fixture

    fake_network.status_code = 500
    with pytest.raises(requests.exceptions.HTTPError, match="upstream HTTP 500"):
        requests.get("http://example.com/failure").raise_for_status()
    assert fake_network.calls == [("GET", "http://example.com/failure")]


def test_outbound_error_is_raised_and_still_recorded(fake_network: FakeNetwork) -> None:
    fake_network.error = OSError("connection refused")
    with pytest.raises(OSError, match="connection refused"):
        httpx.get("http://example.com/down")
    assert fake_network.calls == [("GET", "http://example.com/down")]


def test_async_client_with_transport_stays_fake(fake_network: FakeNetwork) -> None:
    async def exercise() -> tuple[str, int]:
        async with httpx.AsyncClient(
            transport=httpx.AsyncHTTPTransport(), base_url="http://testserver"
        ) as client:
            response = await client.get("https://example.net/attempt")
        return response.text, response.status_code

    body, status = asyncio.run(exercise())
    assert body == fake_network.html
    assert status == 200
    assert fake_network.calls == [("GET", "https://example.net/attempt")]


def test_default_dns_answer_looks_public_but_every_socket_path_is_blocked(
    fake_network: FakeNetwork,
) -> None:
    import ipaddress
    import socket

    assert fake_network.dns.get("example.com") is None
    resolved = socket.gethostbyname("example.com")
    assert resolved == "93.184.216.34"
    assert ipaddress.ip_address(resolved).is_global is True
    with pytest.raises(OSError, match="outbound sockets are disabled"):
        socket.create_connection(("example.com", 80), timeout=1)
    with pytest.raises(OSError, match="outbound sockets are disabled"):
        socket.socket().connect((resolved, 80))


def test_custom_urllib_opener_is_canned(fake_network: FakeNetwork) -> None:
    opener = urllib.request.build_opener()
    with opener.open("http://example.com/opened") as response:
        assert response.status == 200
    assert fake_network.calls == [("GET", "http://example.com/opened")]

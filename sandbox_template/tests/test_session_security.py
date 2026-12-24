import time

import jwt
import pytest

from app.config import settings
from app.core.security import create_access_token, decode_access_token, hash_password
from app.models.user import User
from app.schemas.user import UserCreate

PASSWORD = "correct-horse-battery"


def _register(client, email):
    response = client.post(
        "/auth/register", json=UserCreate(email=email, password=PASSWORD).model_dump()
    )
    assert response.status_code == 201, response.text


def _login(client, email):
    response = client.post("/auth/login", json={"email": email, "password": PASSWORD})
    assert response.status_code == 200, response.text
    return response


def _seed_user(db, email="seed@example.com"):
    user = User(email=email, hashed_password=hash_password(PASSWORD))
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def test_login_sets_defensive_cookie_flags(client):
    _register(client, "flags@example.com")
    response = _login(client, "flags@example.com")

    header = response.headers.get("set-cookie", "")
    assert "session=" in header
    assert "HttpOnly" in header
    assert "SameSite=lax" in header
    assert "Secure" in header
    assert "Path=/" in header


def test_login_accepts_html_form(client, db):
    _seed_user(db, "form@example.com")
    response = client.post(
        "/auth/login",
        data={"email": "form@example.com", "password": PASSWORD},
    )
    assert response.status_code == 200, response.text
    assert "session" in response.cookies
    assert client.get("/auth/me").status_code == 200


def test_create_access_token_honors_zero_expiry():
    issued_at = time.time()
    token = create_access_token("42", expires_minutes=0)
    payload = jwt.decode(token, options={"verify_signature": False})
    expires_at = int(str(payload["exp"]))
    assert expires_at <= issued_at + 1
    assert expires_at >= issued_at - 60


def test_create_access_token_uses_default_expiry_when_omitted():
    issued_at = time.time()
    token = create_access_token("42")
    payload = jwt.decode(token, options={"verify_signature": False})
    expires_at = int(str(payload["exp"]))
    assert expires_at >= issued_at + 59 * 60


def test_expired_session_token_is_rejected(client, db):
    user = _seed_user(db, "expired@example.com")
    token = create_access_token(str(user.id), expires_minutes=-1)

    client.cookies.set("session", token, domain="testserver")
    response = client.get("/auth/me")
    assert response.status_code == 401


def test_tampered_token_signature_is_rejected(client, db):
    user = _seed_user(db, "tampered@example.com")
    token = create_access_token(str(user.id))
    header, payload, signature = token.split(".")
    forged = ".".join([header, payload, signature[:-1] + ("a" if signature[-1] != "a" else "b")])

    client.cookies.set("session", forged, domain="testserver")
    response = client.get("/auth/me")
    assert response.status_code == 401


def test_token_signed_with_wrong_secret_is_rejected(client, db):
    user = _seed_user(db, "wrongsecret@example.com")
    forged = str(
        jwt.encode(
            {"sub": str(user.id)},
            "not-the-real-signing-key",
            algorithm="HS256",
        )
    )

    client.cookies.set("session", forged, domain="testserver")
    response = client.get("/auth/me")
    assert response.status_code == 401


def test_logout_without_session_returns_401(client):
    response = client.post("/auth/logout")
    assert response.status_code == 401
    assert response.json()["detail"] == "Not authenticated"


def test_logout_clears_session_cookie(client):
    _register(client, "logout@example.com")
    _login(client, "logout@example.com")
    assert client.get("/auth/me").status_code == 200

    response = client.post("/auth/logout")
    assert response.status_code == 204
    assert client.get("/auth/me").status_code == 401


def test_orders_are_isolated_per_user(client):
    _register(client, "buyer-a@example.com")
    _login(client, "buyer-a@example.com")
    product = client.post(
        "/api/v1/products",
        json={"name": "Gadget", "sku": "ISO-1", "price_cents": 900},
    )
    assert product.status_code == 201, product.text
    order = client.post(
        "/api/v1/orders", json={"product_id": product.json()["id"], "quantity": 1}
    )
    assert order.status_code == 201, order.text
    order_id = order.json()["id"]

    _register(client, "buyer-b@example.com")
    _login(client, "buyer-b@example.com")
    response = client.get("/api/v1/orders")
    assert response.status_code == 200, response.text
    visible = [item["id"] for item in response.json()]
    assert visible == []
    assert order_id not in visible

    assert client.post("/auth/logout").status_code == 204
    _login(client, "buyer-a@example.com")
    recovered = client.get("/api/v1/orders")
    assert [item["id"] for item in recovered.json()] == [order_id]


def test_logout_delete_cookie_mirrors_set_attributes(client):
    _register(client, "logout-attrs@example.com")
    _login(client, "logout-attrs@example.com")

    response = client.post("/auth/logout")
    assert response.status_code == 204
    header = response.headers.get("set-cookie", "")
    assert "session=" in header
    assert "HttpOnly" in header
    assert "SameSite=lax" in header
    assert "Secure" in header
    assert "Path=/" in header


def test_decode_access_token_requires_sub_and_exp():
    missing_exp = str(
        jwt.encode({"sub": "42"}, settings.secret_key, algorithm="HS256")
    )
    with pytest.raises(jwt.PyJWTError):
        decode_access_token(missing_exp)

    missing_sub = str(
        jwt.encode(
            {"exp": int(time.time()) + 60}, settings.secret_key, algorithm="HS256"
        )
    )
    with pytest.raises(jwt.PyJWTError):
        decode_access_token(missing_sub)

    complete = create_access_token("42")
    assert decode_access_token(complete)["sub"] == "42"
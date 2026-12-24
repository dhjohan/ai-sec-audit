def test_register_login_me_logout(client):
    response = client.post(
        "/auth/register",
        json={"email": "alice@example.com", "password": "secret123"},
    )
    assert response.status_code == 201, response.text
    assert response.json()["email"] == "alice@example.com"

    response = client.post(
        "/auth/login",
        json={"email": "alice@example.com", "password": "secret123"},
    )
    assert response.status_code == 200, response.text
    assert "session" in response.cookies

    response = client.get("/auth/me")
    assert response.status_code == 200
    assert response.json()["email"] == "alice@example.com"

    response = client.post("/auth/logout")
    assert response.status_code == 204

    assert client.get("/auth/me").status_code == 401


def test_duplicate_registration_rejected(client):
    payload = {"email": "bob@example.com", "password": "secret123"}
    assert client.post("/auth/register", json=payload).status_code == 201
    assert client.post("/auth/register", json=payload).status_code == 409


def test_login_with_wrong_password_rejected(client):
    client.post(
        "/auth/register",
        json={"email": "carol@example.com", "password": "secret123"},
    )
    response = client.post(
        "/auth/login",
        json={"email": "carol@example.com", "password": "wrong-password"},
    )
    assert response.status_code == 401


def test_register_validation_does_not_echo_password(client):
    submitted = "Zq9!"
    response = client.post(
        "/auth/register",
        json={"email": "dave@example.com", "password": submitted},
    )
    assert response.status_code == 422
    assert submitted not in response.text
    assert "[redacted]" in response.text


def test_duplicate_email_conflict_returns_409(client, db):
    from app.models.user import User

    db.add(User(email="race@example.com", hashed_password="x"))
    db.commit()
    response = client.post(
        "/auth/register",
        json={"email": "race@example.com", "password": "secret123"},
    )
    assert response.status_code == 409


def test_unknown_email_login_verifies_dummy_hash(client, monkeypatch):
    import app.api.auth as auth_module

    seen: list[tuple[str, str]] = []

    def spy(password: str, hashed_password: str) -> bool:
        seen.append((password, hashed_password))
        return False

    monkeypatch.setattr(auth_module, "verify_password", spy)
    response = client.post(
        "/auth/login",
        json={"email": "nobody@example.com", "password": "whatever"},
    )
    assert response.status_code == 401
    assert seen == [("whatever", auth_module._DUMMY_HASH)]


def test_login_with_invalid_utf8_body_returns_422(client):
    response = client.post(
        "/auth/login",
        content=b"\xff\xfe",
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 422
    assert response.json()["detail"][0]["type"] == "json_invalid"


def test_login_with_malformed_hash_returns_401(client, db):
    from app.core.security import hash_password
    from app.models.user import User

    # Create a user with a valid hash first
    user = User(email="malformed@example.com", hashed_password=hash_password("secret123"))
    db.add(user)
    db.commit()
    db.refresh(user)

    # Corrupt the hash to be unrecognized by pwdlib
    user.hashed_password = "$malformed$hash$"
    db.commit()

    response = client.post(
        "/auth/login",
        json={"email": "malformed@example.com", "password": "secret123"},
    )
    assert response.status_code == 401, response.text
    assert response.json()["detail"] == "Invalid credentials"


def test_login_with_inactive_user_rejected(client, db):
    from app.core.security import hash_password
    from app.models.user import User

    user = User(
        email="inactive@example.com",
        hashed_password=hash_password("secret123"),
        is_active=False,
    )
    db.add(user)
    db.commit()

    response = client.post(
        "/auth/login",
        json={"email": "inactive@example.com", "password": "secret123"},
    )
    assert response.status_code == 401, response.text
    assert response.json()["detail"] == "Invalid credentials"
    assert "session" not in response.cookies

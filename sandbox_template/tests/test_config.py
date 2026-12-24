import importlib

import pytest

import app.config as config_module


def _reload(**env: str | None) -> None:
    for key in ("APP_ENV", "SECRET_KEY", "SESSION_COOKIE_SECURE"):
        if key in env:
            if env[key] is None:
                config_module.os.environ.pop(key, None)
            else:
                config_module.os.environ[key] = env[key]
    importlib.reload(config_module)


@pytest.fixture(autouse=True)
def _restore_settings(monkeypatch):
    monkeypatch.setattr("dotenv.load_dotenv", lambda *args, **kwargs: False)
    original = dict(config_module.os.environ)
    yield
    config_module.os.environ.clear()
    config_module.os.environ.update(original)
    importlib.reload(config_module)


@pytest.mark.parametrize("raw", ["1", "true", "TRUE", "Yes", "on", "ON"])
def test_session_cookie_secure_accepts_truthy_values(raw):
    _reload(SECRET_KEY="test-secret-key-0123456789abcdef", SESSION_COOKIE_SECURE=raw)
    assert config_module.settings.session_cookie_secure is True


@pytest.mark.parametrize("raw", ["0", "false", "no", "off"])
def test_session_cookie_secure_accepts_falsy_values(raw):
    _reload(SECRET_KEY="test-secret-key-0123456789abcdef", SESSION_COOKIE_SECURE=raw)
    assert config_module.settings.session_cookie_secure is False


def test_session_cookie_secure_rejects_unknown_values():
    with pytest.raises(ValueError, match="SESSION_COOKIE_SECURE"):
        _reload(SECRET_KEY="test-secret-key-0123456789abcdef", SESSION_COOKIE_SECURE="nonsense")


def test_session_cookie_secure_defaults_to_true():
    _reload(SECRET_KEY="test-secret-key-0123456789abcdef", SESSION_COOKIE_SECURE=None)
    assert config_module.settings.session_cookie_secure is True


def test_dev_environment_without_secret_key_fails_fast():
    with pytest.raises(ValueError, match="SECRET_KEY must be set"):
        _reload(APP_ENV="dev", SECRET_KEY=None)


def test_test_environment_without_secret_key_fails_fast():
    with pytest.raises(ValueError, match="SECRET_KEY must be set"):
        _reload(APP_ENV="test", SECRET_KEY=None)


def test_dev_placeholder_secret_key_fails_fast():
    with pytest.raises(ValueError, match="placeholder"):
        _reload(APP_ENV="dev", SECRET_KEY="dev-secret-change-in-prod")


def test_production_without_secret_key_fails_fast():
    with pytest.raises(ValueError, match="SECRET_KEY must be set"):
        _reload(APP_ENV="production", SECRET_KEY=None)


def test_production_with_empty_secret_key_fails_fast():
    with pytest.raises(ValueError, match="SECRET_KEY must be set"):
        _reload(APP_ENV="production", SECRET_KEY="   ")


def test_production_placeholder_secret_key_fails_fast():
    with pytest.raises(ValueError, match="placeholder"):
        _reload(APP_ENV="production", SECRET_KEY="dev-secret-change-in-prod")


def test_production_with_real_secret_key_is_accepted():
    _reload(APP_ENV="production", SECRET_KEY="a-unique-random-signing-secret-key")
    assert config_module.settings.secret_key == "a-unique-random-signing-secret-key"


def test_short_secret_key_fails_fast():
    with pytest.raises(ValueError, match="at least 32 characters"):
        _reload(APP_ENV="dev", SECRET_KEY="x" * 31)


def test_secret_key_of_exactly_32_characters_is_accepted():
    _reload(APP_ENV="dev", SECRET_KEY="y" * 32)
    assert config_module.settings.secret_key == "y" * 32


def test_session_max_age_must_be_positive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SESSION_MAX_AGE", "0")
    with pytest.raises(ValueError, match="SESSION_MAX_AGE"):
        importlib.reload(config_module)


def test_access_token_expire_minutes_must_be_positive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ACCESS_TOKEN_EXPIRE_MINUTES", "-5")
    with pytest.raises(ValueError, match="ACCESS_TOKEN_EXPIRE_MINUTES"):
        importlib.reload(config_module)


def test_secret_key_and_cookie_name_are_stripped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SECRET_KEY", "  test-secret-key-0123456789abcdef  ")
    monkeypatch.setenv("SESSION_COOKIE_NAME", "  session  ")
    importlib.reload(config_module)
    assert config_module.settings.secret_key == "test-secret-key-0123456789abcdef"
    assert config_module.settings.session_cookie_name == "session"
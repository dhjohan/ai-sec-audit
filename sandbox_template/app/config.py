import os

from dotenv import load_dotenv

load_dotenv()

_PLACEHOLDER_SECRET = "dev-secret-change-in-prod"
_MIN_SECRET_LENGTH = 32
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})


def _env_flag(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in _TRUTHY:
        return True
    if normalized in _FALSY:
        return False
    raise ValueError(
        f"{name} must be one of the recognized boolean flags, got {raw!r}"
    )


class Settings:
    def __init__(self) -> None:
        self.app_env: str = os.getenv("APP_ENV", "dev").strip().lower()
        self.database_url: str = os.getenv("DATABASE_URL", "sqlite:///./sandbox.db").strip()
        self.secret_key: str = os.getenv("SECRET_KEY", "").strip()
        self.algorithm: str = "HS256"
        self.session_cookie_name: str = os.getenv("SESSION_COOKIE_NAME", "session").strip()
        self.session_max_age: int = int(os.getenv("SESSION_MAX_AGE", "86400"))
        self.session_cookie_secure: bool = _env_flag("SESSION_COOKIE_SECURE", True)
        self.access_token_expire_minutes: int = int(
            os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60")
        )
        self._validate()

    def _validate(self) -> None:
        secret = self.secret_key
        if secret == "":
            raise ValueError(
                "SECRET_KEY must be set in every environment (dev/test included)"
            )
        if secret == _PLACEHOLDER_SECRET:
            raise ValueError(
                "SECRET_KEY still holds the known placeholder value; set a unique secret"
            )
        if len(secret) < _MIN_SECRET_LENGTH:
            raise ValueError(
                f"SECRET_KEY must be at least {_MIN_SECRET_LENGTH} characters; "
                "set a unique random secret"
            )
        if self.session_max_age <= 0:
            raise ValueError("SESSION_MAX_AGE must be a positive number of seconds")
        if self.access_token_expire_minutes <= 0:
            raise ValueError(
                "ACCESS_TOKEN_EXPIRE_MINUTES must be a positive number of minutes"
            )


settings = Settings()
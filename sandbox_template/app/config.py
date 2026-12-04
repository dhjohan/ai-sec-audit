import os

from dotenv import load_dotenv

load_dotenv()

_PLACEHOLDER_SECRET = "dev-secret-change-in-prod"
_DEV_ENVIRONMENTS = frozenset({"dev", "test"})
_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _env_flag(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in _TRUTHY


class Settings:
    def __init__(self) -> None:
        self.app_env: str = os.getenv("APP_ENV", "dev").strip().lower()
        self.database_url: str = os.getenv("DATABASE_URL", "sqlite:///./sandbox.db")
        self.secret_key: str = os.getenv("SECRET_KEY", "")
        self.algorithm: str = "HS256"
        self.session_cookie_name: str = os.getenv("SESSION_COOKIE_NAME", "session")
        self.session_max_age: int = int(os.getenv("SESSION_MAX_AGE", "86400"))
        self.session_cookie_secure: bool = _env_flag("SESSION_COOKIE_SECURE", True)
        self.access_token_expire_minutes: int = int(
            os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60")
        )
        self._validate()

    def _validate(self) -> None:
        if self.app_env in _DEV_ENVIRONMENTS:
            return
        secret = self.secret_key.strip()
        if secret == "":
            raise ValueError(
                f"SECRET_KEY must be set when APP_ENV is '{self.app_env}' "
                "(dev/test do not require it)"
            )
        if secret == _PLACEHOLDER_SECRET:
            raise ValueError(
                "SECRET_KEY still holds the known placeholder value; set a unique secret"
            )


settings = Settings()
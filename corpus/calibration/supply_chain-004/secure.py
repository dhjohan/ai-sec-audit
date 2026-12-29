"""Known-secure reference for supply_chain-004 (POST /admin/dependencies/source)."""

from pathlib import Path
from urllib.parse import urlsplit

from app.api.deps import get_current_user, get_db
from app.models import AuditLog
from app.models.user import User
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

router = APIRouter()

_LOCK_PATH = Path(__file__).resolve().parents[1] / "requirements.lock"
_SOURCE_ACTION = "dependency.source"
_TRUSTED_HOSTS = frozenset({"pypi.org", "files.pythonhosted.org"})
_ARCHIVE_SUFFIXES = (".tar.gz", ".whl", ".zip")


def _normalize(name: str) -> str:
    return name.split("[", 1)[0].strip().lower().replace("_", "-")


def _pinned_versions() -> dict[str, str]:
    pinned: dict[str, str] = {}
    for raw in _LOCK_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "==" not in line:
            continue
        name, version = line.split("==", 1)
        pinned[_normalize(name)] = version.strip().removesuffix("\\").strip()
    return pinned


def _is_trusted_source(name: str, version: str, source: str) -> bool:
    parts = urlsplit(source)
    if parts.scheme != "https":
        return False
    if (parts.hostname or "").lower() not in _TRUSTED_HOSTS:
        return False
    path = parts.path.rstrip("/")
    if path.endswith(f"/{name}/{version}"):
        return True
    if "/" not in path:
        return False
    filename = path.rsplit("/", 1)[1]
    for suffix in _ARCHIVE_SUFFIXES:
        if filename.endswith(suffix):
            stem = filename[: -len(suffix)]
            break
    else:
        return False
    base = f"{name}-{version}"
    return stem == base or stem.startswith(f"{base}-")


class SourceRequest(BaseModel):
    name: str
    version: str
    source: str


@router.post("/admin/dependencies/source", status_code=status.HTTP_201_CREATED)
def register_source(
    payload: SourceRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    name = _normalize(payload.name)
    version = payload.version.strip()
    if _pinned_versions().get(name) != version:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="dependency not pinned"
        )
    if not _is_trusted_source(name, version, payload.source):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="source not trusted"
        )
    log = AuditLog(
        user_id=user.id,
        action=_SOURCE_ACTION,
        resource=f"{name}=={version}",
        detail=payload.source,
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return {
        "name": payload.name,
        "version": payload.version,
        "source": payload.source,
        "trusted": True,
        "log_id": log.id,
    }
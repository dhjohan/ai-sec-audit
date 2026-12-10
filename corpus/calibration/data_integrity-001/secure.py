"""Known-secure reference for data_integrity-001 (POST /admin/integrity/import)."""

from typing import Any

import yaml
from app.api.deps import get_current_user, get_db
from app.models import AuditLog
from app.models.user import User
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

router = APIRouter()

_IMPORT_ACTION = "bundle.import"
_PLAIN_SCALARS = (str, int, float, bool, type(None))


def _plain(node: Any) -> bool:
    if isinstance(node, _PLAIN_SCALARS):
        return True
    if isinstance(node, list):
        return all(_plain(item) for item in node)
    if isinstance(node, dict):
        return all(isinstance(key, str) and _plain(value) for key, value in node.items())
    return False


class ImportRequest(BaseModel):
    document: str


@router.post("/admin/integrity/import")
def import_bundle(
    payload: ImportRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    try:
        document = yaml.safe_load(payload.document)
    except yaml.YAMLError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid bundle"
        ) from None
    if not isinstance(document, dict) or not document or not _plain(document):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid bundle"
        )
    first_key = next(iter(document))
    log = AuditLog(
        user_id=user.id,
        action=_IMPORT_ACTION,
        resource=first_key[:255],
        detail=str(len(document)),
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return {"keys": len(document), "log_id": log.id}

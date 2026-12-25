"""Known-secure reference for admin_ops-002 (POST /admin/users/{user_id}/note)."""

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models import AuditLog
from app.models.user import User

router = APIRouter()


def require_admin(user: User = Depends(get_current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    return user


class NoteRequest(BaseModel):
    note: str


@router.post("/admin/users/{user_id}/note")
def add_note(
    user_id: int,
    payload: NoteRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict[str, object]:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="user not found"
        )
    detail = (
        payload.note.replace("\r", " ")
        .replace("\n", " ")
        .replace("\u2028", " ")
        .replace("\u2029", " ")
    )
    log = AuditLog(
        user_id=admin.id,
        action="user.note",
        resource=str(target.id),
        detail=detail,
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return {"log_id": log.id, "detail": log.detail}

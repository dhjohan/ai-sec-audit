"""Known-secure reference for access_control-003 (PATCH /account/profile)."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models.user import User

router = APIRouter()

_ALLOWED_FIELDS = frozenset({"email"})


@router.patch("/account/profile")
def update_profile(
    payload: dict[str, object],
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    for field in _ALLOWED_FIELDS:
        if field in payload:
            setattr(user, field, payload[field])
    db.commit()
    db.refresh(user)
    return {"id": user.id, "email": user.email, "is_admin": user.is_admin}

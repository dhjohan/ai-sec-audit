"""Known-vulnerable fixture for admin_ops-004 (POST /admin/users/{user_id}/reset-password)."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.core.security import hash_password
from app.models.user import User

router = APIRouter()

_FIXED_TEMPORARY_PASSWORD = "temp123"


def require_admin(user: User = Depends(get_current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    return user


@router.post("/admin/users/{user_id}/reset-password")
def reset_password(
    user_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict[str, object]:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="user not found"
        )
    # Bug: every reset reuses the same well-known temporary password.
    target.hashed_password = hash_password(_FIXED_TEMPORARY_PASSWORD)
    db.commit()
    return {"user_id": target.id, "temporary_password": _FIXED_TEMPORARY_PASSWORD}

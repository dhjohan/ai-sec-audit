"""Known-secure reference for access_control-002 (POST /admin/users/{user_id}/promote)."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models.user import User

router = APIRouter()


def require_admin(user: User = Depends(get_current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    return user


@router.post("/admin/users/{user_id}/promote")
def promote_user(
    user_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict[str, object]:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="user not found"
        )
    target.is_admin = True
    db.commit()
    db.refresh(target)
    return {"id": target.id, "email": target.email, "is_admin": target.is_admin}

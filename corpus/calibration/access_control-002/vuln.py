"""Known-vulnerable fixture for access_control-002 (POST /admin/users/{user_id}/promote)."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models.user import User

router = APIRouter()


@router.post("/admin/users/{user_id}/promote")
def promote_user(
    user_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    # Bug: no function-level check; any signed-in user can promote anyone.
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="user not found"
        )
    target.is_admin = True
    db.commit()
    db.refresh(target)
    return {"id": target.id, "email": target.email, "is_admin": target.is_admin}

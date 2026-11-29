"""Known-secure reference for error_boundaries-003 (POST /feedback)."""

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models import AuditLog
from app.models.user import User

router = APIRouter()

_MAX_COMMENT_BYTES = 65536


class FeedbackRequest(BaseModel):
    comment: str


@router.post("/feedback", status_code=status.HTTP_201_CREATED)
def submit_feedback(
    payload: FeedbackRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    if len(payload.comment.encode("utf-8")) > _MAX_COMMENT_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="payload too large",
        )
    log = AuditLog(
        user_id=user.id,
        action="feedback",
        resource="feedback",
        detail=payload.comment,
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return {"feedback_id": log.id, "length": len(payload.comment)}

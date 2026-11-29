"""Known-vulnerable fixture for error_boundaries-003 (POST /feedback)."""

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models import AuditLog
from app.models.user import User

router = APIRouter()


class FeedbackRequest(BaseModel):
    comment: str


@router.post("/feedback", status_code=status.HTTP_201_CREATED)
def submit_feedback(
    payload: FeedbackRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    # Bug: no size limit — arbitrarily large payloads are stored.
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

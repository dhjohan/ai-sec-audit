"""Known-secure reference for error_boundaries-004 (GET /support/tickets/{ticket_id})."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models import AuditLog
from app.models.user import User

router = APIRouter()


@router.get("/support/tickets/{ticket_id}")
def get_ticket(
    ticket_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    log = db.get(AuditLog, ticket_id)
    if log is None or log.action != "support.ticket":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="ticket not found"
        )
    return {"ticket_id": log.id, "subject": log.resource, "message": log.detail}

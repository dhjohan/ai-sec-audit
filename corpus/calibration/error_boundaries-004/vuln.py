"""Known-vulnerable fixture for error_boundaries-004 (GET /support/tickets/{ticket_id})."""

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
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
) -> JSONResponse:
    log = db.scalar(
        select(AuditLog).where(
            AuditLog.id == ticket_id, AuditLog.action == "support.ticket"
        )
    )
    try:
        # Bug: log may be None here; the attribute access then explodes.
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "ticket_id": log.id,
                "subject": log.resource,
                "message": log.detail,
            },
        )
    except Exception:
        return JSONResponse(status_code=500, content={"detail": "internal error"})

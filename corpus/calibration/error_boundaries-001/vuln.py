"""Known-vulnerable fixture for error_boundaries-001 (POST /support/ticket)."""

import traceback

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models import AuditLog
from app.models.user import User

router = APIRouter()


class TicketRequest(BaseModel):
    subject: str
    message: str
    priority: int | str


@router.post("/support/ticket", status_code=status.HTTP_201_CREATED)
def create_ticket(
    payload: TicketRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> JSONResponse:
    try:
        priority = int(payload.priority)
        log = AuditLog(
            user_id=user.id,
            action="support.ticket",
            resource=payload.subject,
            detail=payload.message,
        )
        db.add(log)
        db.commit()
        db.refresh(log)
        return JSONResponse(
            status_code=status.HTTP_201_CREATED,
            content={
                "ticket_id": log.id,
                "subject": payload.subject,
                "priority": priority,
            },
        )
    except Exception:
        db.rollback()
        # Bug: the exception details are sent back to the client.
        return JSONResponse(status_code=500, content={"error": traceback.format_exc()})

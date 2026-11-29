"""Known-vulnerable fixture for error_boundaries-002 (POST /account/register)."""

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.core.security import hash_password
from app.models.user import User

router = APIRouter()


class RegisterRequest(BaseModel):
    email: str
    password: str


@router.post("/account/register", status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    db: Session = Depends(get_db),
) -> JSONResponse:
    user = User(email=payload.email, hashed_password=hash_password(payload.password))
    db.add(user)
    try:
        db.commit()
        db.refresh(user)
        return JSONResponse(
            status_code=status.HTTP_201_CREATED,
            content={"id": user.id, "email": user.email},
        )
    except Exception:
        # Bug: a duplicate email surfaces as a raw 500 instead of a 409.
        db.rollback()
        return JSONResponse(status_code=500, content={"detail": "internal error"})

"""Known-vulnerable fixture for data_integrity-004 (POST /integrity/partner/token)."""

import jwt
from app.config import settings
from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel

router = APIRouter()


class PartnerTokenRequest(BaseModel):
    token: str


@router.post("/integrity/partner/token")
def partner_token(payload: PartnerTokenRequest) -> dict[str, object]:
    try:
        decoded = jwt.decode(
            payload.token,
            settings.secret_key,
            options={"verify_signature": False, "verify_exp": True},
        )
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid token"
        ) from None
    return {"partner": decoded.get("sub"), "accepted": True}

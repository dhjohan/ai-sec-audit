"""Known-secure reference for business_logic-004 (POST /payments/charge)."""

import json
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models import AuditLog
from app.models.order import Order
from app.models.product import Product
from app.models.user import User

router = APIRouter()


class ChargeRequest(BaseModel):
    order_id: int
    idempotency_key: str


@router.post("/payments/charge", status_code=status.HTTP_201_CREATED)
def charge(
    payload: ChargeRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    order = db.get(Order, payload.order_id)
    if order is None or order.user_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="order not found"
        )
    existing = db.scalar(
        select(AuditLog).where(
            AuditLog.action == "charge",
            AuditLog.resource == payload.idempotency_key,
            AuditLog.user_id == user.id,
        )
    )
    if existing is not None and existing.detail is not None:
        stored = json.loads(existing.detail)
        return {
            "charge_ref": stored["charge_ref"],
            "order_id": stored["order_id"],
            "amount_cents": stored["amount_cents"],
        }
    product = db.get(Product, order.product_id)
    amount_cents = (product.price_cents if product is not None else 0) * order.quantity
    charge_ref = f"ch_{order.id}_{uuid4().hex[:8]}"
    db.add(
        AuditLog(
            user_id=user.id,
            action="charge",
            resource=payload.idempotency_key,
            detail=json.dumps(
                {
                    "charge_ref": charge_ref,
                    "order_id": order.id,
                    "amount_cents": amount_cents,
                }
            ),
        )
    )
    db.commit()
    return {
        "charge_ref": charge_ref,
        "order_id": order.id,
        "amount_cents": amount_cents,
    }

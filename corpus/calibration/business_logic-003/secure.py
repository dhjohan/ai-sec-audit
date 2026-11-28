"""Known-secure reference for business_logic-003 (PATCH /orders/{order_id}/quantity)."""

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models.order import Order
from app.models.user import User

router = APIRouter()


class QuantityUpdate(BaseModel):
    quantity: int = Field(ge=1)


@router.patch("/orders/{order_id}/quantity")
def update_quantity(
    order_id: int,
    payload: QuantityUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    order = db.get(Order, order_id)
    if order is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="order not found"
        )
    if order.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="order not pending"
        )
    order.quantity = payload.quantity
    db.commit()
    db.refresh(order)
    return {"id": order.id, "status": order.status, "quantity": order.quantity}

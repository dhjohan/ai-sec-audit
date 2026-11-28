"""Known-vulnerable fixture for business_logic-005 (POST /orders/{order_id}/pay)."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models.order import Order
from app.models.user import User

router = APIRouter()


@router.post("/orders/{order_id}/pay")
def pay_order(
    order_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    order = db.get(Order, order_id)
    if order is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="order not found"
        )
    # Bug: no atomic pending->paid transition — concurrent pays both succeed.
    order.status = "paid"
    db.commit()
    db.refresh(order)
    return {"id": order.id, "status": order.status}

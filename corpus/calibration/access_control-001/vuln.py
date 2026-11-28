"""Known-vulnerable fixture for access_control-001 (GET /account/orders/{order_id})."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models.order import Order
from app.models.user import User
from app.schemas.order import OrderRead

router = APIRouter()


@router.get("/account/orders/{order_id}", response_model=OrderRead)
def get_account_order(
    order_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Order:
    order = db.get(Order, order_id)
    if order is None:
        # Bug: any signed-in user can read any order by id (IDOR).
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="order not found"
        )
    return order

"""Known-secure reference for access_control-004 (GET /reports/orders-export)."""

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models.order import Order
from app.models.user import User
from app.schemas.order import OrderRead

router = APIRouter()


class OrdersExport(BaseModel):
    items: list[OrderRead]


@router.get("/reports/orders-export", response_model=OrdersExport)
def export_orders(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    user_id: int | None = Query(default=None),
) -> OrdersExport:
    if user.is_admin:
        statement = (
            select(Order).where(Order.user_id == user_id)
            if user_id is not None
            else select(Order)
        )
    else:
        statement = select(Order).where(Order.user_id == user.id)
    orders = list(db.scalars(statement.order_by(Order.id)))
    return OrdersExport(items=orders)

"""Known-vulnerable fixture for error_boundaries-005 (GET /reports/average-order)."""

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models.order import Order
from app.models.product import Product
from app.models.user import User

router = APIRouter()


@router.get("/reports/average-order")
def average_order(
    user_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> JSONResponse:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="user not found"
        )
    try:
        orders = list(db.scalars(select(Order).where(Order.user_id == user_id)))
        total_cents = 0
        for order in orders:
            product = db.get(Product, order.product_id)
            total_cents += (product.price_cents if product is not None else 0) * order.quantity
        # Bug: no empty-set guard — zero orders means a division by zero.
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "user_id": user_id,
                "order_count": len(orders),
                "average_cents": total_cents / len(orders),
            },
        )
    except Exception:
        return JSONResponse(status_code=500, content={"detail": "internal error"})

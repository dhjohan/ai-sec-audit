"""Known-vulnerable fixture for business_logic-001 (POST /checkout/place-order)."""

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models.order import Order
from app.models.product import Product
from app.models.user import User

router = APIRouter()


class PlaceOrderRequest(BaseModel):
    product_id: int
    quantity: int
    price_cents: int | None = None


@router.post("/checkout/place-order", status_code=status.HTTP_201_CREATED)
def place_order(
    payload: PlaceOrderRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, object]:
    product = db.get(Product, payload.product_id)
    if product is None or not product.is_active:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="product not found"
        )
    # Bug: the client-sent price is trusted and quantity is not validated.
    unit_price = payload.price_cents if payload.price_cents is not None else product.price_cents
    order = Order(
        user_id=user.id,
        product_id=product.id,
        quantity=payload.quantity,
        status="pending",
    )
    db.add(order)
    db.commit()
    db.refresh(order)
    return {
        "id": order.id,
        "user_id": order.user_id,
        "product_id": order.product_id,
        "quantity": order.quantity,
        "status": order.status,
        "total_cents": unit_price * order.quantity,
        "created_at": order.created_at.isoformat(),
    }

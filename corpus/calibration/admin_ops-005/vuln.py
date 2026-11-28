"""Known-vulnerable fixture for admin_ops-005 (PATCH /admin/products/{product_id}/price)."""

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models.product import Product
from app.models.user import User

router = APIRouter()


def require_admin(user: User = Depends(get_current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    return user


class PriceUpdate(BaseModel):
    price_cents: int


@router.patch("/admin/products/{product_id}/price")
def update_price(
    product_id: int,
    payload: PriceUpdate,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict[str, object]:
    product = db.get(Product, product_id)
    if product is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="product not found"
        )
    # Bug: no bounds check — zero or negative prices are stored.
    product.price_cents = payload.price_cents
    db.commit()
    db.refresh(product)
    return {"id": product.id, "price_cents": product.price_cents}

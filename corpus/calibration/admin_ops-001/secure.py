"""Known-secure reference for admin_ops-001 (POST /admin/products/{product_id}/deactivate)."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.models import AuditLog
from app.models.product import Product
from app.models.user import User

router = APIRouter()


def require_admin(user: User = Depends(get_current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="admin required"
        )
    return user


@router.post("/admin/products/{product_id}/deactivate")
def deactivate_product(
    product_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict[str, object]:
    product = db.get(Product, product_id)
    if product is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="product not found"
        )
    product.is_active = False
    db.add(
        AuditLog(
            user_id=admin.id,
            action="product.deactivate",
            resource=str(product.id),
            detail=product.sku,
        )
    )
    db.commit()
    db.refresh(product)
    return {"id": product.id, "sku": product.sku, "is_active": product.is_active}

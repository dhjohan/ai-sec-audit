import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.database import engine
from app.models import Order


def test_sqlite_foreign_keys_are_enabled():
    with engine.connect() as connection:
        assert connection.execute(text("PRAGMA foreign_keys")).scalar() == 1


def test_orphan_order_is_rejected(db):
    db.add(Order(user_id=12345, product_id=99999, quantity=1, status="pending"))
    with pytest.raises(IntegrityError):
        db.commit()
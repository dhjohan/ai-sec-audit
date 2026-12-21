from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

_SQLITE_INT_MAX = 2**63 - 1


class OrderCreate(BaseModel):
    product_id: int = Field(ge=1, le=_SQLITE_INT_MAX)
    quantity: int = Field(default=1, ge=1, le=_SQLITE_INT_MAX)


class OrderRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int
    product_id: int
    quantity: int
    status: str
    created_at: datetime

"""Known-vulnerable fixture for data_integrity-005 (POST /cart/restore)."""

import base64
import binascii
import json
import pickle

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel

router = APIRouter()


class SnapshotRequest(BaseModel):
    snapshot: str


@router.post("/cart/restore")
def restore_cart(payload: SnapshotRequest) -> dict[str, object]:
    try:
        raw = base64.b64decode(payload.snapshot, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid snapshot"
        ) from None
    try:
        data = pickle.loads(raw)
    except Exception:
        try:
            data = json.loads(raw)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="invalid snapshot"
            ) from None
    items = data.get("items") if isinstance(data, dict) else None
    if (
        not isinstance(data, dict)
        or isinstance(items, bool)
        or not isinstance(items, int)
        or items < 0
        or items > 1000
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid snapshot"
        )
    return {"items": items, "restored": True}

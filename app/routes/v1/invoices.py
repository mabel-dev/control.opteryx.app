from typing import Any
from typing import Dict
from typing import List

from fastapi import APIRouter
from fastapi import Depends
from fastapi import status

from app.auth.deps import require_bearer_token

router = APIRouter(tags=["Invoices"])


@router.get("/v1/invoices", status_code=status.HTTP_200_OK)
def list_invoices(claims: Dict[str, Any] = Depends(require_bearer_token)) -> List[dict]:
    """Placeholder: return an empty invoices list."""
    return []


@router.get("/v1/invoices/{invoice_id}", status_code=status.HTTP_200_OK)
def get_invoice(invoice_id: str, claims: Dict[str, Any] = Depends(require_bearer_token)) -> dict:
    """Placeholder: return a minimal invoice representation."""
    return {"invoice_id": invoice_id, "status": "not_found", "amount": None}

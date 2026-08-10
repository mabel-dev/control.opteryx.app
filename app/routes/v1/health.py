"""Health check endpoint."""

from fastapi import APIRouter
from fastapi import status
from app import docs

router = APIRouter()


@router.get(
    "/health",
    status_code=status.HTTP_200_OK,
    summary="Health check",
    description="Returns service health status.",
    tags=["Health"],
    include_in_schema=False,
)
def health_check() -> dict:
    """Simple health check endpoint."""
    return {"status": "ok"}

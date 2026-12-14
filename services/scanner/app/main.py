from datetime import UTC, datetime

from fastapi import FastAPI
from pydantic import BaseModel


class HealthResponse(BaseModel):
    """Health check response payload for the scanner worker."""

    status: str
    service: str
    timestamp: str


app = FastAPI(
    title="ProdVet Scanner Worker",
    version="0.1.0",
    description="Deterministic and AI-assisted security scanner for web app repositories.",
)


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    """Return service liveness metadata."""
    return HealthResponse(
        status="ok",
        service="prodvet-scanner",
        timestamp=datetime.now(UTC).isoformat(),
    )

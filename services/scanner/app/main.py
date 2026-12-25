from datetime import UTC, datetime
from typing import Annotated

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.fetcher import (
    ArchiveFetchError,
    ArchiveTimeoutError,
    ArchiveTooLargeError,
    UnsafeArchiveError,
)
from app.scanner import scan_github_repository
from app.schemas import ScanRequest, ScanResult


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


@app.exception_handler(RequestValidationError)
def validation_exception_handler(
    _request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """Return 422 validation errors without echoing sensitive request input fields."""
    sanitized_errors = [
        {
            "loc": err.get("loc"),
            "msg": err.get("msg"),
            "type": err.get("type"),
        }
        for err in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": sanitized_errors})


def get_http_client() -> httpx.Client | None:
    """FastAPI dependency hook for injecting a custom httpx.Client in tests."""
    return None


def get_llm_http_client() -> httpx.Client | None:
    """FastAPI dependency hook for injecting a custom LLM httpx.Client in tests."""
    return None


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    """Return service liveness metadata."""
    return HealthResponse(
        status="ok",
        service="prodvet-scanner",
        timestamp=datetime.now(UTC).isoformat(),
    )


@app.post("/scan", response_model=ScanResult)
def run_scan(
    request: ScanRequest,
    http_client: Annotated[httpx.Client | None, Depends(get_http_client)] = None,
    llm_client: Annotated[httpx.Client | None, Depends(get_llm_http_client)] = None,
) -> ScanResult:
    """Fetch a GitHub repository snapshot safely and execute deterministic analyzers."""
    try:
        return scan_github_repository(
            request,
            client=http_client,
            llm_client=llm_client,
        )
    except ArchiveTimeoutError as exc:
        raise HTTPException(
            status_code=504,
            detail="Timed out downloading repository archive",
        ) from exc
    except UnsafeArchiveError as exc:
        raise HTTPException(
            status_code=422,
            detail="Repository archive rejected due to unsafe contents or untrusted redirect",
        ) from exc
    except ArchiveTooLargeError as exc:
        raise HTTPException(
            status_code=422,
            detail="Repository archive exceeds configured size or file count limits",
        ) from exc
    except ArchiveFetchError as exc:
        raise HTTPException(
            status_code=502,
            detail="Failed to fetch repository archive from GitHub",
        ) from exc

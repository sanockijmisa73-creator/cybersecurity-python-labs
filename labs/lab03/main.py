import logging
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from labs.lab03.config import THRESHOLD, UNIT
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize the database at startup."""
    initialize_database()
    yield


app = FastAPI(
    title="Container Configuration Risk Registry",
    description=(
        "Variant 14. Container configuration audit. "
        f"Risk unit: {UNIT}. Threshold: {THRESHOLD}. "
        "Allowed risk values: 0-10."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


@app.exception_handler(sqlite3.Error)
async def database_error(
    request: Request,
    exc: sqlite3.Error,
) -> JSONResponse:
    """Handle unexpected database errors."""
    logger.error("Database error", exc_info=exc)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal database error"},
    )


@app.get("/ping", tags=["System"])
def ping() -> dict[str, str]:
    """Check API availability."""
    return {"status": "ok"}


@app.get("/student", tags=["System"])
def student() -> dict[str, str | int]:
    """Return student information."""
    return {
        "student_name": STUDENT_NAME,
        "group_name": GROUP_NAME,
        "variant_number": VARIANT_NUMBER,
    }

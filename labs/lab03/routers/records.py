import sqlite3
from typing import Annotated

from fastapi import APIRouter, Body, HTTPException, Path, Query, Response

from labs.lab03 import repository
from labs.lab03.config import MAX_VALUE, MIN_VALUE
from labs.lab03.schemas import RecordCreate, RecordRead, RecordReplace, Status

router = APIRouter(prefix="/records", tags=["Records"])

ERRORS = {
    404: {"description": "Record or category not found"},
    409: {"description": "Duplicate record code"},
}


@router.get("", response_model=list[RecordRead])
def list_records(
    category_id: Annotated[int | None, Query(gt=0)] = None,
    status: Status | None = None,
    min_value: Annotated[float | None, Query(ge=MIN_VALUE, le=MAX_VALUE)] = None,
    q: Annotated[str | None, Query(min_length=1, max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[dict]:
    """Return filtered records with pagination."""
    return repository.list_records(category_id, status, min_value, q, limit, offset)


@router.post(
    "",
    response_model=RecordRead,
    status_code=201,
    responses=ERRORS,
)
def create_record(data: RecordCreate) -> dict:
    """Create one record."""
    try:
        return repository.create_record(data)
    except repository.NotFoundError as exc:
        raise HTTPException(404, str(exc)) from None
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Duplicate record code") from None


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=201,
    responses=ERRORS,
)
def bulk_create_records(
    items: Annotated[list[RecordCreate], Body(min_length=1, max_length=100)],
) -> list[dict]:
    """Create all records in one transaction."""
    try:
        return repository.bulk_create_records(items)
    except repository.NotFoundError as exc:
        raise HTTPException(404, str(exc)) from None
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Duplicate record code") from None


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    responses={404: ERRORS[404]},
)
def get_record(
    record_id: Annotated[int, Path(gt=0)],
) -> dict:
    """Return a single record."""
    try:
        return repository.get_record(record_id)
    except repository.NotFoundError as exc:
        raise HTTPException(404, str(exc)) from None


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    responses=ERRORS,
)
def replace_record(
    record_id: Annotated[int, Path(gt=0)],
    data: RecordReplace,
) -> dict:
    """Replace all editable record fields."""
    try:
        return repository.replace_record(record_id, data)
    except repository.NotFoundError as exc:
        raise HTTPException(404, str(exc)) from None
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Duplicate record code") from None


@router.delete(
    "/{record_id}",
    status_code=204,
    responses={404: ERRORS[404]},
)
def delete_record(
    record_id: Annotated[int, Path(gt=0)],
) -> Response:
    """Delete one record."""
    try:
        repository.delete_record(record_id)
    except repository.NotFoundError as exc:
        raise HTTPException(404, str(exc)) from None

    return Response(status_code=204)

import sqlite3
from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, Response

from labs.lab03 import repository
from labs.lab03.schemas import CategoryCreate, CategoryRead

router = APIRouter(prefix="/categories", tags=["Categories"])


@router.get("", response_model=list[CategoryRead])
def list_categories() -> list[dict]:
    """Return all categories."""
    return repository.list_categories()


@router.post(
    "",
    response_model=CategoryRead,
    status_code=201,
    responses={409: {"description": "Duplicate category"}},
)
def create_category(data: CategoryCreate) -> dict:
    """Create a new category."""
    try:
        return repository.create_category(data.name)
    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Category already exists",
        ) from None


@router.delete(
    "/{category_id}",
    status_code=204,
    responses={
        404: {"description": "Category not found"},
        409: {"description": "Category is not empty"},
    },
)
def delete_category(
    category_id: Annotated[int, Path(gt=0)],
) -> Response:
    """Delete an empty category."""
    try:
        repository.delete_category(category_id)
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from None
    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Category contains records",
        ) from None

    return Response(status_code=204)

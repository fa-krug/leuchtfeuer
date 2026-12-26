from __future__ import annotations

from fastapi import HTTPException


class ApiError(HTTPException):
    def __init__(self, status_code: int, code: str, detail: str | None = None):
        super().__init__(status_code=status_code, detail=detail or code)
        self.code = code


def not_found(what: str = "object") -> ApiError:
    """404; ``what`` is the English noun of the object."""
    return ApiError(404, "not_found", f"{what} not found")


def bad_request(code: str, detail: str) -> ApiError:
    return ApiError(400, code, detail)

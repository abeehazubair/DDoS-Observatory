"""Stable error codes. Clients switch on `code`, never on `message`."""


class AppError(Exception):
    def __init__(self, status: int, code: str, message: str, headers: dict | None = None, details=None):
        self.status, self.code, self.message = status, code, message
        self.headers, self.details = headers or {}, details


def bad_request(code: str, message: str, details=None) -> AppError:
    return AppError(400, code, message, details=details)


def not_found(what: str = "Resource") -> AppError:
    return AppError(404, "NOT_FOUND", f"{what} not found.")

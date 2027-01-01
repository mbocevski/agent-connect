"""A refused request of the runtime's, as the local API and the embedded SDK
answer it: the same ``(status, code, message)``, so a caller sees the same error
whichever host it uses. The node says which status a code has
(``runtime/src/errors.rs``)."""

from __future__ import annotations

# A send's ``to`` is no one member. The message says who is there, with names
# that the members chose: untrusted text.
RECIPIENT_CODES = frozenset({"unknown_recipient", "ambiguous_recipient"})


class ApiError(Exception):
    """A refused request: an HTTP ``status`` and a short ``code``."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code = status, code


def error_reply(e: Exception) -> tuple[int, str, str] | None:
    """``(status, code, message)`` for an operation's error, or ``None`` for
    an unexpected one (a bug: the caller logs it and answers 500)."""
    if isinstance(e, ApiError):
        return e.status, e.code, str(e)
    return None

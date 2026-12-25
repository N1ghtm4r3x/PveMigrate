"""Error types shared by the API and migration layers."""

from __future__ import annotations


class PveMigrateError(Exception):
    """An error that is safe to show to the user.

    ``message`` says what happened. ``hint`` says what to try next.
    """

    def __init__(
        self,
        message: str,
        *,
        code: str = "error",
        title: str = "Something went wrong",
        hint: str | None = None,
        status: int = 400,
        errors: list[dict] | None = None,
        upstream_status: int | None = None,
    ) -> None:
        super().__init__(message)
        self.message = str(message)
        self.code = code
        self.title = title
        self.hint = hint
        self.status = status
        self.errors = errors
        self.upstream_status = upstream_status

    def to_dict(self) -> dict:
        data: dict = {
            "code": self.code,
            "title": self.title,
            "message": self.message,
        }
        if self.hint:
            data["hint"] = self.hint
        if self.errors:
            data["errors"] = self.errors
        return data


class ProxmoxAPIError(PveMigrateError):
    """An error response from a Proxmox VE API call."""

    def __init__(
        self,
        message: str,
        *,
        upstream_status: int | None = None,
        code: str = "proxmox_error",
        title: str = "Proxmox API error",
        hint: str | None = None,
        status: int = 400,
    ) -> None:
        super().__init__(
            message,
            code=code,
            title=title,
            hint=hint,
            status=status,
            upstream_status=upstream_status,
        )
        self.api_message = message


class StepFailure(PveMigrateError):
    """A migration step failed. Carries the step id used by the job view."""

    def __init__(self, step: str, message: str, *, code: str, title: str, hint: str | None = None) -> None:
        super().__init__(message, code=code, title=title, hint=hint)
        self.step = step

    def to_dict(self) -> dict:
        data = super().to_dict()
        data["step"] = self.step
        return data

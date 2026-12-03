"""Stable, public errors. Messages must not contain credentials or private data."""


class SDKError(Exception):
    status = 400
    code = "invalid_request"
    public_message = "Invalid request."


class AuthenticationError(SDKError):
    status = 401
    code = "authentication_required"
    public_message = "Invalid or missing access token."


class Forbidden(SDKError):
    status = 403
    code = "forbidden"
    public_message = "Access denied."


class Conflict(SDKError):
    status = 409
    code = "conflict"
    public_message = "Conflicting request."


class InvalidInput(SDKError):
    status = 422
    code = "invalid_input"
    public_message = "Invalid input."


class Unavailable(SDKError):
    status = 503
    code = "unavailable"
    public_message = "Service unavailable."

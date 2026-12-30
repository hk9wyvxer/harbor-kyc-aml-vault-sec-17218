"""Structured API error values shared by route handlers.

Handlers return a status code and a JSON ready mapping. This module
keeps error codes stable across transport layers and gives the HTTP
front end one place to translate unexpected exceptions.
"""

STATUS_BY_CODE = {
    "unauthenticated": 401,
    "forbidden": 403,
    "not_found": 404,
    "invalid_id": 400,
    "invalid_json": 400,
    "invalid_input": 400,
    "bad_signature": 401,
    "stale_timestamp": 400,
    "missing_nonce": 400,
    "replay": 409,
    "rate_limited": 429,
    "no_route": 404,
    "method_not_allowed": 405,
    "infra_unavailable": 503,
    "internal_error": 500,
}

MESSAGE_BY_CODE = {
    "unauthenticated": "partner authentication is required",
    "forbidden": "the calling partner cannot access this record",
    "not_found": "the requested record was not found",
    "invalid_id": "the identifier has an unsupported shape",
    "invalid_json": "the body is not a JSON object",
    "invalid_input": "one or more fields failed validation",
    "bad_signature": "the webhook signature did not verify",
    "stale_timestamp": "the webhook timestamp is outside the window",
    "missing_nonce": "the webhook nonce header is required",
    "replay": "the webhook nonce has already been accepted",
    "rate_limited": "the partner call rate is above the local limit",
    "no_route": "the route is not defined",
    "method_not_allowed": "the method is not defined for this route",
    "infra_unavailable": "a configured infrastructure service is unavailable",
    "internal_error": "the service could not complete the operation",
}


class ApiError(Exception):
    """Exception carrying a stable code and HTTP status."""

    def __init__(self, code, detail=None):
        self.code = code
        self.status = STATUS_BY_CODE.get(code, 400)
        self.detail = detail or MESSAGE_BY_CODE.get(code, code)
        super().__init__(self.detail)

    def body(self):
        return {"error": self.code, "message": self.detail}

    def as_tuple(self):
        return self.status, self.body()


def error_body(code, detail=None):
    body = {"error": code}
    message = detail or MESSAGE_BY_CODE.get(code)
    if message:
        body["message"] = message
    return body


def error_tuple(code, detail=None):
    return STATUS_BY_CODE.get(code, 400), error_body(code, detail)


def normalize_result(result):
    status, body = result
    if isinstance(body, dict) and "error" in body and "message" not in body:
        enriched = dict(body)
        message = MESSAGE_BY_CODE.get(body["error"])
        if message:
            enriched["message"] = message
        return int(status), enriched
    return int(status), body


def is_error_status(status):
    return int(status) >= 400


def is_client_error(status):
    return 400 <= int(status) < 500


def is_server_error(status):
    return int(status) >= 500


def exception_result(exc):
    if isinstance(exc, ApiError):
        return exc.as_tuple()
    if isinstance(exc, LookupError):
        return error_tuple("not_found")
    if isinstance(exc, ValueError):
        return error_tuple("invalid_input", str(exc)[:160])
    return error_tuple("internal_error")


def known_codes():
    return sorted(STATUS_BY_CODE)


def describe_code(code):
    return {
        "code": code,
        "status": STATUS_BY_CODE.get(code, 400),
        "message": MESSAGE_BY_CODE.get(code, ""),
        "known": code in STATUS_BY_CODE,
    }

REMEDIATION_BY_CODE = {
    "unauthenticated": "send a valid partner bearer token",
    "forbidden": "use the owning partner token",
    "not_found": "check the record identifier",
    "invalid_id": "send a numeric dossier id or valid subject id",
    "invalid_json": "send a JSON object body",
    "bad_signature": "sign the exact raw body bytes",
    "stale_timestamp": "send a current unix timestamp",
    "missing_nonce": "send a unique x-nonce header",
    "replay": "generate a fresh nonce for each webhook",
    "rate_limited": "slow partner call volume",
    "infra_unavailable": "check PostgreSQL and Redis health",
}


def remediation_catalog():
    return dict(sorted(REMEDIATION_BY_CODE.items()))


def describe_all_codes():
    return [describe_code(code) for code in known_codes()]

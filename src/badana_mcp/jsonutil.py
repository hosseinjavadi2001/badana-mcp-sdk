import hashlib
import json
import math
import re
from .errors import InvalidInput

RESERVED = {"organization", "organizationid", "org", "orgid", "tenant", "tenantid",
            "authorization", "accesstoken", "bearertoken", "token", "host",
            "idempotencykey", "apikey", "clientsecret", "password", "badanaorganization",
            "badanaapproval"}


def reserved(name):
    return re.sub(r"[^a-z0-9]", "", name.lower()) in RESERVED


def check_arguments(value, depth=0):
    if depth > 64:
        raise InvalidInput()
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str) or reserved(k):
                raise InvalidInput()
            check_arguments(v, depth + 1)
    elif isinstance(value, list):
        for v in value:
            check_arguments(v, depth + 1)


def strict_loads(data):
    def pairs(items):
        result = dict(items)
        if len(result) != len(items):
            raise ValueError("Duplicate key")
        return result

    def invalid(_):
        raise ValueError("Non-finite number")

    return json.loads(data, object_pairs_hook=pairs, parse_constant=invalid)


def validate_json(value, depth=0):
    """Reject non-JSON Python values instead of silently coercing keys or tuples."""
    if depth > 64:
        raise ValueError("JSON nesting exceeds limit")
    if type(value) is dict:
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("JSON object keys must be strings")
            validate_json(item, depth + 1)
    elif type(value) is list:
        for item in value:
            validate_json(item, depth + 1)
    elif type(value) is float:
        if not math.isfinite(value):
            raise ValueError("Non-finite number")
    elif type(value) not in (str, int, bool, type(None)):
        raise ValueError("Not a JSON value")


def canonical(value):
    validate_json(value)
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def fingerprint(value):
    return hashlib.sha256(canonical(value)).hexdigest()

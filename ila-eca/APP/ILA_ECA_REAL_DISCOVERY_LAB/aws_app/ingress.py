"""Bounded JSON parsing and responses for the authenticated HTTP API Lambda."""

from __future__ import annotations

import base64
import json
import math
import re


MAX_BODY_BYTES = 3 * 1024 * 1024


def _pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("API_DUPLICATE_JSON_KEY")
        obj[key] = value
    return obj


def _nonfinite(_value):
    raise ValueError("API_NONFINITE_JSON")


def _float(value):
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("API_NONFINITE_JSON")
    return parsed


def parse_event(event):
    """Return (method, raw_path, object_body, lowercase_headers).

    Called only after principal_from_event succeeds. No decoding of route paths,
    proxy URLs, or trust in X-User/X-Domain headers is introduced here.
    """
    context = event.get("requestContext", {})
    http = context.get("http", {})
    method = http.get("method")
    path = event.get("rawPath")
    if method not in {"GET", "POST", "PUT", "DELETE", "PATCH"}:
        raise ValueError("API_METHOD_INVALID")
    if (type(path) is not str or not path.startswith("/") or len(path) > 1024
            or not re.fullmatch(r"/[A-Za-z0-9_./-]*", path)
            or "//" in path or any(part in {".", ".."} for part in path.split("/"))):
        raise ValueError("API_PATH_INVALID")
    headers = event.get("headers") or {}
    if type(headers) is not dict or any(type(k) is not str or type(v) is not str for k, v in headers.items()):
        raise ValueError("API_HEADERS_INVALID")
    headers = {key.lower(): value for key, value in headers.items()}
    encoded = event.get("body")
    if encoded is None or encoded == "":
        return method, path, {}, headers
    if type(encoded) is not str or len(encoded) > MAX_BODY_BYTES * 2:
        raise ValueError("API_BODY_TOO_LARGE")
    if event.get("isBase64Encoded") is True:
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError) as exc:
            raise ValueError("API_BODY_ENCODING_INVALID") from exc
    elif event.get("isBase64Encoded") in {False, None}:
        raw = encoded.encode("utf-8")
    else:
        raise ValueError("API_BODY_ENCODING_INVALID")
    if len(raw) > MAX_BODY_BYTES:
        raise ValueError("API_BODY_TOO_LARGE")
    if headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise ValueError("API_JSON_CONTENT_TYPE_REQUIRED")
    try:
        body = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_nonfinite, parse_float=_float)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("API_JSON_INVALID") from exc
    if type(body) is not dict:
        raise ValueError("API_OBJECT_BODY_REQUIRED")
    return method, path, body, headers


def response(status, body):
    return {
        "statusCode": status,
        "headers": {
            "content-type": "application/json; charset=utf-8",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
        },
        "isBase64Encoded": False,
        "body": json.dumps(body, ensure_ascii=False, allow_nan=False, separators=(",", ":")),
    }

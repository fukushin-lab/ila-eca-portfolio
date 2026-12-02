"""The authenticated API Gateway HTTP API v2 boundary.

JWT signature verification belongs to the configured API Gateway JWT authorizer.
This module accepts only its trusted integration claims and rechecks the intended
pool, public client, access-token use, lifetime and scope. It does not decode an
Authorization header or trust identity headers from a browser. Case and domain
membership remain server-side database decisions.

The Lambda resource policy must restrict invocation to this API; no Function URL
or direct public invoke path is supported. A fabricated Lambda test event is not
an authentication mechanism.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
import re
from typing import Mapping


@dataclass(frozen=True)
class CloudPrincipal:
    subject: str
    issuer: str
    groups: tuple[str, ...] = ()


def _required(value: str | None, env_name: str) -> str:
    resolved = value if value is not None else os.environ.get(env_name, "")
    if not isinstance(resolved, str) or not resolved:
        raise PermissionError("AUTH_CONFIGURATION_REQUIRED")
    return resolved


def _epoch(value, code: str) -> int:
    # API Gateway integration claims can contain numbers encoded as strings.
    if type(value) is int and value >= 0:
        return value
    if type(value) is str and re.fullmatch(r"[0-9]{1,16}", value):
        return int(value)
    raise PermissionError(code)


def _groups(value) -> tuple[str, ...]:
    # Groups are informational. Authorization must use persisted memberships.
    if value is None:
        return ()
    if type(value) is str:
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            return ()
    if type(value) is not list or len(value) > 100:
        return ()
    if any(type(item) is not str or not item or len(item) > 128 for item in value):
        return ()
    return tuple(sorted(set(value)))


def principal_from_event(
    event: Mapping,
    *,
    expected_issuer: str | None = None,
    expected_client_id: str | None = None,
    expected_api_id: str | None = None,
    required_scope: str | None = None,
    now: int | None = None,
) -> CloudPrincipal:
    """Build a principal from API Gateway's verified access-token claims only.

    Optional expectations and clock are dependency injection for local tests.
    Production expectations come from deployment configuration, never event data.
    """
    issuer = _required(expected_issuer, "ILA_COGNITO_ISSUER")
    client = _required(expected_client_id, "ILA_COGNITO_CLIENT_ID")
    api_id = _required(expected_api_id, "ILA_API_ID")
    scope = required_scope if required_scope is not None else os.environ.get(
        "ILA_AUTH_SCOPE", "ila-eca/api"
    )
    if not isinstance(scope, str) or not scope or " " in scope:
        raise PermissionError("AUTH_CONFIGURATION_REQUIRED")
    if not isinstance(event, Mapping) or event.get("version") != "2.0":
        raise PermissionError("AUTH_API_GATEWAY_V2_REQUIRED")
    context = event.get("requestContext")
    if not isinstance(context, Mapping) or context.get("apiId") != api_id:
        raise PermissionError("AUTH_API_SOURCE_MISMATCH")
    authorizer = context.get("authorizer", {})
    jwt = authorizer.get("jwt", {}) if isinstance(authorizer, Mapping) else {}
    claims = jwt.get("claims") if isinstance(jwt, Mapping) else None
    if not isinstance(claims, Mapping):
        raise PermissionError("AUTH_VERIFIED_JWT_REQUIRED")
    if claims.get("iss") != issuer or claims.get("client_id") != client:
        raise PermissionError("AUTH_ISSUER_OR_CLIENT_MISMATCH")
    if claims.get("token_use") != "access":
        raise PermissionError("AUTH_ACCESS_TOKEN_REQUIRED")
    subject = claims.get("sub")
    if type(subject) is not str or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", subject):
        raise PermissionError("AUTH_SUBJECT_INVALID")
    clock = int(datetime.now(timezone.utc).timestamp()) if now is None else now
    if type(clock) is not int:
        raise PermissionError("AUTH_CLOCK_INVALID")
    expiry = _epoch(claims.get("exp"), "AUTH_EXPIRY_REQUIRED")
    issued = _epoch(claims.get("iat"), "AUTH_ISSUED_AT_REQUIRED")
    if expiry <= clock or issued > clock + 30 or issued >= expiry:
        raise PermissionError("AUTH_TOKEN_EXPIRED_OR_NOT_YET_VALID")
    if "nbf" in claims and _epoch(claims["nbf"], "AUTH_NOT_BEFORE_INVALID") > clock + 30:
        raise PermissionError("AUTH_TOKEN_NOT_YET_VALID")
    scopes = claims.get("scope")
    if type(scopes) is not str or scope not in scopes.split():
        raise PermissionError("AUTH_SCOPE_REQUIRED")
    # A resource-bound access token may have aud unrelated to the public client.
    # This deployment uses no resource binding; reject unexpected audiences.
    audience = claims.get("aud")
    if audience is not None and audience != client:
        raise PermissionError("AUTH_AUDIENCE_MISMATCH")
    return CloudPrincipal(subject=subject, issuer=issuer, groups=_groups(claims.get("cognito:groups")))

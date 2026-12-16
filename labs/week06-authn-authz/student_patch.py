"""Student task: authenticate tokens and authorize each object. Sandbox only."""

import jwt


def decode_identity(token: str, secret: str, audience: str) -> str:
    """Return the authenticated subject or raise jwt.InvalidTokenError.

    Use PyJWT verification with HS256 as the only allowed algorithm, the supplied
    secret/audience, and required sub, exp and aud claims. Do not read claims with
    signature verification disabled. Never accept an unsigned token.
    """
    if not isinstance(token, str) or not token:
        raise jwt.InvalidTokenError("Token must be a non-empty string")

    payload = jwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        audience=audience,
        options={
            "verify_signature": True,
            "require": ["sub", "exp", "aud"],
        },
    )

    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub:
        raise jwt.InvalidTokenError("Missing or invalid subject claim")

    return sub


def owns_order(user: str, order: dict) -> bool:
    """Return True only when the authenticated user owns this order."""
    if not isinstance(user, str) or not user or not isinstance(order, dict):
        return False

    for field in ("owner", "user_id", "user", "sub"):
        if field in order:
            return order[field] == user

    return False
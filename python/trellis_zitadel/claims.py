"""Reading a verified token's claims the way the fleet agreed to (the same
rules as the Ruby Trellis::Zitadel::Claims)."""

from __future__ import annotations

from typing import Any

CLIENT = "urn:jumpstartlab:client"


def verified_email(claims: Any) -> str | None:
    """The address, only when Zitadel says it is verified. A user can set their
    email to anything until they confirm it, so every rule keyed on an address
    must use this. Missing email_verified means no."""
    if not isinstance(claims, dict) or claims.get("email_verified") is not True:
        return None
    email = str(claims.get("email") or "").strip().lower()
    return email or None


def actor(claims: Any) -> str | None:
    """The immediate actor of an exchanged (RFC 8693) token: the top-level
    act.sub. None when there is no act claim (a direct sign-in). A malformed act
    yields "", which no allowlist matches, so it is refused rather than mistaken
    for a direct sign-in."""
    if not isinstance(claims, dict) or "act" not in claims:
        return None
    act = claims["act"]
    return str(act.get("sub") or "") if isinstance(act, dict) else ""


def client(claims: Any) -> str | None:
    """The tenant the caller belongs to (identity's stampClient action)."""
    value = str(claims.get(CLIENT) or "") if isinstance(claims, dict) else ""
    return value or None

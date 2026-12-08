"""Is this a genuine Zitadel token, meant for this app? The same rules as the
Ruby TokenVerifier and IdTokenVerifier (lib/trellis/zitadel/):

- RS256 against the issuer's keys (KeySet); iss is the issuer; aud includes one
  of ``audience`` (a project id, or a list); exp and nbf hold, with LEEWAY
  seconds of clock skew;
- exp, iat and sub are present, iat is not in the future, sub is a non-empty
  string;
- an access token is not an ID token (it carries no nonce or at_hash): ID
  tokens prove a sign-in to the app that asked for one, not access to anyone
  else;
- azp is ``client_id``, when one is pinned.

A key Zitadel minted moments ago may not be published yet: it signs with a key
the moment it creates it, and the key reaches /oauth/v2/keys a beat later. A
token under a kid minted in the last FRESH_KID_WINDOW therefore waits up to
``publish_wait`` for it, refetching every PUBLISH_POLL. Any other unknown kid is
refused at once.
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import re
import time
from typing import Any, Iterable

import jwt

from .errors import Error, Invalid, Unavailable
from .key_set import KeySet

logger = logging.getLogger("trellis_zitadel")

LEEWAY = 30
ID_TOKEN_CLAIMS = ("nonce", "at_hash")
REQUIRED_CLAIMS = ["exp", "iat", "sub"]
JWT_SHAPE = re.compile(r"\A[\w-]+\.[\w-]+\.[\w-]+\Z")
FRESH_KID_WINDOW = 60
PUBLISH_WAIT = 5
PUBLISH_POLL = 0.5
# Zitadel ids are sonyflakes: the bits above the low 24 count 10 ms ticks since
# this epoch (2019-04-29 UTC), so a kid says when its key was minted.
ZITADEL_ID_EPOCH = 1556496000.0
_SONYFLAKE = re.compile(r"\A\d{15,20}\Z")


class TokenVerifier:
    """Checks access tokens (bearer tokens on an API)."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str | Iterable[str],
        client_id: str | None = None,
        jwks_uri: str | None = None,
        keys: KeySet | None = None,
        publish_wait: float = PUBLISH_WAIT,
    ) -> None:
        self.issuer = str(issuer).rstrip("/")
        values = [audience] if isinstance(audience, str) else list(audience or [])
        self.audiences = [str(a).strip() for a in values if a is not None and str(a).strip()]
        if not self.audiences:
            raise ValueError("a TokenVerifier needs at least one audience")
        self._client_id = str(client_id) if client_id is not None else None
        # Injected keys are kept; otherwise the process-wide set is looked up on
        # each use, so KeySet.reset() reaches verifiers built earlier too.
        self._injected_keys = keys
        self._jwks_uri = jwks_uri or f"{self.issuer}/oauth/v2/keys"
        self._publish_wait = publish_wait

    # ------------------------------------------------------------------ public

    def verify(self, token: str) -> dict:
        """The token's claims. Raises Invalid (answer 401) or Unavailable (503).
        Blocks while fetching keys: from async code, use ``averify``."""
        claims = self._decode(token)
        self._check(claims, self._claim_problem(claims))
        return claims

    async def averify(self, token: str) -> dict:
        """``verify`` for async code: never blocks the event loop."""
        claims = await self._adecode(token)
        self._check(claims, self._claim_problem(claims))
        return claims

    def verify_or_none(self, token: str) -> dict | None:
        """The claims, or None for any token that doesn't verify. Unavailable
        still raises: "Zitadel is down" is not "this token is forged"."""
        try:
            return self.verify(token)
        except Invalid:
            return None

    async def averify_or_none(self, token: str) -> dict | None:
        try:
            return await self.averify(token)
        except Invalid:
            return None

    # ----------------------------------------------------------------- private

    def _key_set(self) -> KeySet:
        return self._injected_keys or KeySet.for_uri(self._jwks_uri)

    def _decode(self, token: str) -> dict:
        kid = self._kid(token)
        keys = self._key_set()
        jwk = _find(keys.keys(), kid)
        if jwk is None:
            jwk = _find(keys.keys(refresh=True), kid)
        if jwk is None and _fresh_kid(kid):
            deadline = time.monotonic() + self._publish_wait
            while jwk is None and time.monotonic() < deadline:
                time.sleep(PUBLISH_POLL)
                jwk = _find(keys.keys(refresh="poll"), kid)
            if jwk is not None:
                logger.info("zitadel.jwks kid appeared after a wait")
        return self._finish(token, jwk)

    async def _adecode(self, token: str) -> dict:
        kid = self._kid(token)
        keys = self._key_set()
        jwk = _find(await keys.akeys(), kid)
        if jwk is None:
            jwk = _find(await keys.akeys(refresh=True), kid)
        if jwk is None and _fresh_kid(kid):
            deadline = time.monotonic() + self._publish_wait
            while jwk is None and time.monotonic() < deadline:
                await asyncio.sleep(PUBLISH_POLL)
                jwk = _find(await keys.akeys(refresh="poll"), kid)
            if jwk is not None:
                logger.info("zitadel.jwks kid appeared after a wait")
        return self._finish(token, jwk)

    @staticmethod
    def _kid(token: Any) -> str:
        token = token if isinstance(token, str) else ""
        if not JWT_SHAPE.match(token):
            raise Invalid("not a JWT")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as e:
            raise Invalid(str(e)) from e
        if header.get("alg") != "RS256":
            raise Invalid("unsupported algorithm")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise Invalid("token has no kid")
        return kid

    def _finish(self, token: str, jwk: dict | None) -> dict:
        if jwk is None:
            raise Invalid("unknown signing key")
        try:
            key = jwt.PyJWK(jwk, algorithm="RS256").key
            return jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                audience=self.audiences,
                issuer=self.issuer,
                leeway=LEEWAY,
                options={"require": REQUIRED_CLAIMS, "verify_aud": True},
            )
        except jwt.PyJWTError as e:
            raise Invalid(str(e)) from e

    @staticmethod
    def _check(claims: dict, problem: str | None) -> None:
        if problem:
            raise Invalid(problem)

    def _claim_problem(self, claims: dict) -> str | None:
        return _common_problem(claims) or self._access_problem(claims)

    def _access_problem(self, claims: dict) -> str | None:
        if any(name in claims for name in ID_TOKEN_CLAIMS):
            return "an ID token is not an access token"
        if self._client_id is not None and str(claims.get("azp", "")) != self._client_id:
            return "wrong client"
        return None


class IdTokenVerifier(TokenVerifier):
    """Checks the ID token an app receives at the end of its own sign-in (the
    authorization-code flow): the proof that this person just signed in to this
    app. Not for bearer tokens on an API; TokenVerifier refuses ID tokens.

        SIGN_IN = IdTokenVerifier(issuer=..., client_id=os.environ["OIDC_CLIENT_ID"])
        claims = SIGN_IN.verify(tokens["id_token"], nonce=session_nonce)

    The same signature, issuer, expiry and key handling as TokenVerifier, then:
    aud includes the client id (and, when aud names more than one party, azp is
    the client id), sub and iat hold, and the nonce matches the one this sign-in
    started with, compared in constant time.
    """

    def __init__(self, *, issuer: str, client_id: str, **options: Any) -> None:
        self._expected_client = str(client_id)
        super().__init__(issuer=issuer, audience=client_id, **options)

    def verify(self, token: str, *, nonce: str) -> dict:  # type: ignore[override]
        claims = self._decode(token)
        self._check(claims, _common_problem(claims) or self._id_problem(claims, nonce))
        return claims

    async def averify(self, token: str, *, nonce: str) -> dict:  # type: ignore[override]
        claims = await self._adecode(token)
        self._check(claims, _common_problem(claims) or self._id_problem(claims, nonce))
        return claims

    def verify_or_none(self, token: str, *, nonce: str) -> dict | None:  # type: ignore[override]
        try:
            return self.verify(token, nonce=nonce)
        except Invalid:
            return None

    async def averify_or_none(self, token: str, *, nonce: str) -> dict | None:  # type: ignore[override]
        try:
            return await self.averify(token, nonce=nonce)
        except Invalid:
            return None

    def _id_problem(self, claims: dict, nonce: str) -> str | None:
        aud = claims.get("aud")
        audiences = aud if isinstance(aud, list) else [aud]
        if len(audiences) > 1 and str(claims.get("azp", "")) != self._expected_client:
            return "wrong client"
        expected = str(nonce or "").encode()
        actual = str(claims.get("nonce", "")).encode()
        if not expected or not hmac.compare_digest(actual, expected):
            return "nonce mismatch"
        return None


def _common_problem(claims: dict) -> str | None:
    """What any Zitadel token must satisfy, access or ID."""
    iat = claims.get("iat")
    if isinstance(iat, bool) or not isinstance(iat, (int, float)) or iat > time.time() + LEEWAY:
        return "invalid iat"
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub:
        return "invalid sub"
    return None


def _find(jwks: dict, kid: str) -> dict | None:
    for key in jwks.get("keys", []):
        if isinstance(key, dict) and key.get("kid") == kid:
            return key
    return None


def _fresh_kid(kid: str) -> bool:
    if not _SONYFLAKE.match(kid):
        return False
    age = time.time() - (ZITADEL_ID_EPOCH + (int(kid) >> 24) / 100.0)
    return -5 <= age <= FRESH_KID_WINDOW


__all__ = ["TokenVerifier", "IdTokenVerifier", "Error", "Invalid", "Unavailable"]

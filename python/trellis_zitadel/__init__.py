"""Checking that a Zitadel token is genuine, done the same way everywhere
(identity#53). The Python port of the Ruby gem's Trellis::Zitadel in this repo:
the same rules, the same key handling, the same split between a token that is
not genuine (Invalid, answer 401) and Zitadel being unreachable with no keys
cached (Unavailable, answer 503 with Retry-After).

    VERIFIER = TokenVerifier(issuer="https://identity.jumpstartlab.com",
                             audience=os.environ["ZITADEL_PROJECT_ID"])
    claims = VERIFIER.verify(bearer)          # sync code
    claims = await VERIFIER.averify(bearer)   # async code: never blocks the loop
    claims_mod.verified_email(claims)

Authentication only: whether a token is genuine, unexpired and meant for this
app. Who may do what stays in each app.
"""

from .errors import Error, Invalid, Unavailable
from .key_set import KeySet
from .verifier import IdTokenVerifier, TokenVerifier
from . import claims

__all__ = ["Error", "Invalid", "Unavailable", "KeySet", "TokenVerifier", "IdTokenVerifier", "claims"]

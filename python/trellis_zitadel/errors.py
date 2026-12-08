class Error(Exception):
    """Any refusal. Code that catches only Error fails closed."""


class Invalid(Error):
    """A token that is not genuine, or not for us. Answer 401.

    When a PyJWT error caused it, that error is ``__cause__`` (e.g.
    ``jwt.ExpiredSignatureError``), for apps that report a reason code."""


class Unavailable(Error):
    """There is no key set to check against: Zitadel unreachable and nothing
    cached. Answer 503 with ``Retry-After: retry_after``, not 401."""

    retry_after = 5

"""Real RS256 tokens against an in-memory key endpoint. Nothing talks to a
network. Mirrors test/zitadel_test.rb case for case, plus the async paths."""

import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

import trellis_zitadel as z
from trellis_zitadel import claims as zc
from trellis_zitadel.verifier import ZITADEL_ID_EPOCH

ISSUER = "https://identity.example.com"
AUDIENCE = "111111111111111111"


def make_key(kid):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
    public.update(kid=kid, alg="RS256", use="sig")
    return {"kid": kid, "private": private, "jwk": public}


OLD = make_key("100000000000000001")
NEW = make_key("100000000000000002")


def fresh_kid():
    ticks = int((time.time() - ZITADEL_ID_EPOCH) * 100)
    return str(ticks << 24)


class Endpoint:
    """A JWKS endpoint that serves whichever keys it is told to and counts calls."""

    def __init__(self, keys):
        self.keys = keys
        self.calls = 0
        self.fail = False
        self.publish_after = None  # (calls, key): add key once calls reach it

    def __call__(self):
        self.calls += 1
        if self.fail:
            raise z.Error("JWKS unreachable: test")
        if self.publish_after and self.calls >= self.publish_after[0]:
            self.keys = self.keys + [self.publish_after[1]]
            self.publish_after = None
        return {"keys": [k["jwk"] for k in self.keys]}


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def endpoint():
    return Endpoint([OLD])


@pytest.fixture
def keys(endpoint, clock):
    return z.KeySet("test://jwks", fetcher=endpoint, clock=clock)


@pytest.fixture
def verifier(keys):
    return z.TokenVerifier(issuer=ISSUER, audience=AUDIENCE, keys=keys, publish_wait=0.6)


def token(key=OLD, kid=None, headers=None, **claims):
    now = int(time.time())
    payload = {"iss": ISSUER, "aud": [AUDIENCE], "sub": "42", "iat": now, "exp": now + 600}
    payload.update(claims)
    payload = {k: v for k, v in payload.items() if v is not None}
    return jwt.encode(payload, key["private"], algorithm="RS256",
                      headers={"kid": kid or key["kid"], **(headers or {})})


def refused(verifier, tok, pattern=None):
    with pytest.raises(z.Invalid) as error:
        verifier.verify(tok)
    if pattern:
        assert pattern in str(error.value)
    assert verifier.verify_or_none(tok) is None


# --- the token ---------------------------------------------------------------

def test_a_genuine_access_token_verifies(verifier):
    claims = verifier.verify(token())
    assert claims["sub"] == "42"


async def test_a_genuine_access_token_verifies_async(verifier):
    claims = await verifier.averify(token())
    assert claims["sub"] == "42"


def test_any_of_several_audiences_is_accepted(keys):
    v = z.TokenVerifier(issuer=ISSUER, audience=["999", AUDIENCE], keys=keys)
    assert v.verify(token())
    assert z.TokenVerifier(issuer=ISSUER + "/", audience="999, " + AUDIENCE, keys=keys).audiences == ["999, " + AUDIENCE]


def test_wrong_issuer_audience_or_expiry_is_refused(verifier):
    refused(verifier, token(iss="https://evil.example.com"))
    refused(verifier, token(aud=["999"]))
    refused(verifier, token(exp=int(time.time()) - 120))


def test_the_cause_names_what_went_wrong(verifier):
    with pytest.raises(z.Invalid) as error:
        verifier.verify(token(exp=int(time.time()) - 120))
    assert isinstance(error.value.__cause__, jwt.ExpiredSignatureError)


def test_thirty_seconds_of_clock_skew_is_allowed_and_no_more(verifier):
    now = int(time.time())
    assert verifier.verify(token(exp=now - 20))
    refused(verifier, token(exp=now - 40))
    assert verifier.verify(token(iat=now + 20, nbf=now + 20))
    refused(verifier, token(iat=now + 40))


def test_sub_exp_and_iat_are_required(verifier):
    refused(verifier, token(sub=None))
    refused(verifier, token(exp=None))
    refused(verifier, token(iat=None))
    refused(verifier, token(sub=""))


def test_an_id_token_is_not_an_access_token(verifier):
    refused(verifier, token(nonce="n"), "ID token")
    refused(verifier, token(at_hash="h"), "ID token")


def test_a_pinned_client_refuses_tokens_minted_for_another(keys):
    v = z.TokenVerifier(issuer=ISSUER, audience=AUDIENCE, client_id="cli", keys=keys)
    assert v.verify(token(azp="cli"))
    refused(v, token(azp="other"), "wrong client")
    refused(v, token(), "wrong client")


def test_garbage_and_wrong_algorithms_are_refused(verifier):
    refused(verifier, "")
    refused(verifier, None)
    refused(verifier, "not.a.jwt!")
    hs = jwt.encode({"iss": ISSUER, "aud": AUDIENCE, "sub": "1", "iat": 1, "exp": 2**40},
                    "secret" * 8, algorithm="HS256", headers={"kid": OLD["kid"]})
    refused(verifier, hs, "algorithm")
    head, body, _sig = token().split(".")
    refused(verifier, f"{head}.{body}.AAAA")
    refused(verifier, jwt.encode({"sub": "1"}, OLD["private"], algorithm="RS256"), "no kid")


def test_an_audience_is_required_to_build_a_verifier():
    with pytest.raises(ValueError):
        z.TokenVerifier(issuer=ISSUER, audience="")
    with pytest.raises(ValueError):
        z.TokenVerifier(issuer=ISSUER, audience=[None, " "])


# --- the keys ----------------------------------------------------------------

def test_keys_are_fetched_once_and_reused(verifier, endpoint):
    for _ in range(3):
        verifier.verify(token())
    assert endpoint.calls == 1


def test_a_rotated_key_is_picked_up_by_refetching(verifier, endpoint, clock):
    verifier.verify(token())
    clock.now += 10
    endpoint.keys = [OLD, NEW]
    assert verifier.verify(token(NEW))
    assert endpoint.calls == 2


async def test_a_rotated_key_is_picked_up_by_refetching_async(verifier, endpoint, clock):
    await verifier.averify(token())
    clock.now += 10
    endpoint.keys = [OLD, NEW]
    assert await verifier.averify(token(NEW))
    assert endpoint.calls == 2


def test_forged_kids_cannot_turn_every_request_into_a_fetch(verifier, endpoint, clock):
    verifier.verify(token())
    clock.now += 10
    forged = make_key("100000000000000099")  # an old sonyflake: no wait
    for _ in range(5):
        refused(verifier, token(forged))
    assert endpoint.calls == 2, "one refetch for the unknown kid, then the throttle holds"


def test_with_no_keys_and_zitadel_down_it_is_unavailable_not_invalid(verifier, endpoint):
    endpoint.fail = True
    with pytest.raises(z.Unavailable) as error:
        verifier.verify(token())
    assert error.value.retry_after == 5
    with pytest.raises(z.Unavailable):
        verifier.verify_or_none(token())


async def test_with_no_keys_and_zitadel_down_it_is_unavailable_async(verifier, endpoint):
    endpoint.fail = True
    with pytest.raises(z.Unavailable):
        await verifier.averify(token())
    with pytest.raises(z.Unavailable):
        await verifier.averify_or_none(token())


def test_a_down_zitadel_is_retried_no_sooner_than_retry_after(verifier, endpoint, clock):
    endpoint.fail = True
    for _ in range(3):
        with pytest.raises(z.Unavailable):
            verifier.verify(token())
    assert endpoint.calls == 1
    clock.now += z.KeySet.RETRY_AFTER
    endpoint.fail = False
    assert verifier.verify(token())
    assert endpoint.calls == 2


def test_a_failed_refresh_keeps_serving_the_keys_it_had(verifier, endpoint, clock):
    verifier.verify(token())
    clock.now += z.KeySet.TTL + z.KeySet.MIN_REFRESH_INTERVAL + 1
    endpoint.fail = True
    assert verifier.verify(token())
    assert endpoint.calls == 2


def test_a_key_minted_moments_ago_is_waited_for(endpoint):
    fresh = make_key(fresh_kid())
    endpoint.publish_after = (3, fresh)  # Zitadel publishes it a beat after signing
    v = z.TokenVerifier(issuer=ISSUER, audience=AUDIENCE,
                        keys=z.KeySet("test://jwks2", fetcher=endpoint), publish_wait=3)
    assert v.verify(token(fresh))


async def test_a_key_minted_moments_ago_is_waited_for_async(endpoint):
    fresh = make_key(fresh_kid())
    endpoint.publish_after = (3, fresh)
    v = z.TokenVerifier(issuer=ISSUER, audience=AUDIENCE,
                        keys=z.KeySet("test://jwks2", fetcher=endpoint), publish_wait=3)
    assert await v.averify(token(fresh))


def test_a_fresh_kid_that_never_appears_is_refused_after_the_wait(endpoint):
    fresh = make_key(fresh_kid())
    v = z.TokenVerifier(issuer=ISSUER, audience=AUDIENCE,
                        keys=z.KeySet("test://jwks3", fetcher=endpoint), publish_wait=0.6)
    started = time.monotonic()
    with pytest.raises(z.Invalid):
        v.verify(token(fresh))
    assert time.monotonic() - started < 3


def test_the_process_wide_set_is_shared_per_uri():
    z.KeySet.reset()
    assert z.KeySet.for_uri("https://a/keys") is z.KeySet.for_uri("https://a/keys")
    assert z.KeySet.for_uri("https://a/keys") is not z.KeySet.for_uri("https://b/keys")


def test_a_verifier_built_before_a_reset_uses_the_fresh_shared_set():
    z.KeySet.reset()
    v = z.TokenVerifier(issuer=ISSUER, audience=AUDIENCE)
    z.KeySet.reset()
    z.KeySet.for_uri(f"{ISSUER}/oauth/v2/keys").put({"keys": [OLD["jwk"]]})
    assert v.verify(token())
    z.KeySet.reset()


async def test_an_unreachable_issuer_is_unavailable_for_real():
    z.KeySet.reset()
    v = z.TokenVerifier(issuer="http://127.0.0.1:9", audience=AUDIENCE)
    with pytest.raises(z.Unavailable):
        await v.averify(token())
    with pytest.raises(z.Unavailable):
        v.verify(token())
    z.KeySet.reset()


# --- ID tokens ---------------------------------------------------------------

@pytest.fixture
def sign_in(keys):
    return z.IdTokenVerifier(issuer=ISSUER, client_id="web", keys=keys)


def test_an_id_token_for_this_client_with_the_right_nonce_verifies(sign_in):
    assert sign_in.verify(token(aud="web", nonce="abc"), nonce="abc")["sub"] == "42"


async def test_an_id_token_verifies_async(sign_in):
    assert (await sign_in.averify(token(aud="web", nonce="abc"), nonce="abc"))["sub"] == "42"


def test_an_id_token_with_the_wrong_or_no_nonce_is_refused(sign_in):
    with pytest.raises(z.Invalid, match="nonce"):
        sign_in.verify(token(aud="web", nonce="abc"), nonce="abd")
    with pytest.raises(z.Invalid, match="nonce"):
        sign_in.verify(token(aud="web"), nonce="abc")
    with pytest.raises(z.Invalid, match="nonce"):
        sign_in.verify(token(aud="web", nonce=""), nonce="")
    assert sign_in.verify_or_none(token(aud="web", nonce="abc"), nonce="x") is None


def test_an_id_token_for_another_client_is_refused(sign_in):
    with pytest.raises(z.Invalid):
        sign_in.verify(token(aud="other", nonce="abc"), nonce="abc")
    with pytest.raises(z.Invalid, match="wrong client"):
        sign_in.verify(token(aud=["web", "other"], azp="other", nonce="abc"), nonce="abc")
    assert sign_in.verify(token(aud=["web", "other"], azp="web", nonce="abc"), nonce="abc")


def test_an_id_token_still_needs_a_good_signature_expiry_and_sub(sign_in):
    forged = make_key(OLD["kid"])
    with pytest.raises(z.Invalid):
        sign_in.verify(token(forged, aud="web", nonce="abc"), nonce="abc")
    with pytest.raises(z.Invalid):
        sign_in.verify(token(aud="web", nonce="abc", exp=int(time.time()) - 120), nonce="abc")
    with pytest.raises(z.Invalid):
        sign_in.verify(token(aud="web", nonce="abc", sub=""), nonce="abc")


# --- claims ------------------------------------------------------------------

def test_only_a_verified_address_is_an_address():
    assert zc.verified_email({"email": " Ann@Example.com ", "email_verified": True}) == "ann@example.com"
    assert zc.verified_email({"email": "ann@example.com", "email_verified": "true"}) is None
    assert zc.verified_email({"email": "ann@example.com"}) is None
    assert zc.verified_email({"email": "", "email_verified": True}) is None
    assert zc.verified_email(None) is None


def test_actor_and_client():
    assert zc.actor({"sub": "1"}) is None
    assert zc.actor({"act": {"sub": "svc"}}) == "svc"
    assert zc.actor({"act": "svc"}) == ""
    assert zc.actor({"act": {}}) == ""
    assert zc.client({zc.CLIENT: "acme"}) == "acme"
    assert zc.client({}) is None

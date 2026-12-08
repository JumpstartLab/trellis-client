// Real RS256 tokens against an in-memory key endpoint. Nothing talks to a
// network. Mirrors test/zitadel_test.rb case for case.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPair, exportJWK, SignJWT, errors } from "jose";
import { KeySet, TokenVerifier, IdTokenVerifier, Invalid, Unavailable, ZitadelError, Claims } from "../index.js";

const ISSUER = "https://identity.example.com";
const AUDIENCE = "111111111111111111";
const ZITADEL_ID_EPOCH = Date.UTC(2019, 3, 29) / 1000;
const quiet = { info() {}, warn() {} };

async function makeKey(kid) {
  const { privateKey, publicKey } = await generateKeyPair("RS256", { extractable: true });
  return { kid, privateKey, jwk: { ...(await exportJWK(publicKey)), kid, alg: "RS256", use: "sig" } };
}

const OLD = await makeKey("100000000000000001");
const NEW = await makeKey("100000000000000002");
const freshKid = () => String(BigInt(Math.floor((Date.now() / 1000 - ZITADEL_ID_EPOCH) * 100)) << 24n);
const now = () => Math.floor(Date.now() / 1000);

class Endpoint {
  constructor(keys) { this.keys = keys; this.calls = 0; this.fail = false; this.publishAfter = null; }
  fetch = async () => {
    this.calls += 1;
    if (this.fail) throw new ZitadelError("JWKS unreachable: test");
    if (this.publishAfter && this.calls >= this.publishAfter[0]) {
      this.keys = [...this.keys, this.publishAfter[1]];
      this.publishAfter = null;
    }
    return { keys: this.keys.map((k) => k.jwk) };
  };
}

async function token(key = OLD, { kid = key.kid, alg = "RS256", ...claims } = {}) {
  const payload = { iss: ISSUER, aud: [AUDIENCE], sub: "42", iat: now(), exp: now() + 600, ...claims };
  for (const [k, v] of Object.entries(payload)) if (v === undefined) delete payload[k];
  const header = { alg };
  if (kid !== null) header.kid = kid;
  return new SignJWT(payload).setProtectedHeader(header).sign(key.privateKey);
}

let clock, endpoint, keys, verifier;
beforeEach(() => {
  clock = { now: 1000 };
  endpoint = new Endpoint([OLD]);
  keys = new KeySet("test://jwks", { fetcher: endpoint.fetch, clock: () => clock.now, logger: quiet });
  verifier = new TokenVerifier({ issuer: ISSUER, audience: AUDIENCE, keys, logger: quiet, publishWait: 0.6 });
});

async function refused(v, tok, pattern) {
  const error = await v.verify(tok).then(() => null, (e) => e);
  assert.ok(error instanceof Invalid, `expected Invalid, got ${error}`);
  assert.equal(error.status, 401);
  if (pattern) assert.match(error.message, pattern);
  assert.equal(await v.verifyOrNull(tok), null);
}

// --- the token ---------------------------------------------------------------

test("a genuine access token verifies", async () => {
  assert.equal((await verifier.verify(await token())).sub, "42");
});

test("any of several audiences is accepted", async () => {
  const v = new TokenVerifier({ issuer: ISSUER, audience: ["999", AUDIENCE], keys });
  assert.ok(await v.verify(await token()));
});

test("wrong issuer, audience or expiry is refused", async () => {
  await refused(verifier, await token(OLD, { iss: "https://evil.example.com" }));
  await refused(verifier, await token(OLD, { aud: ["999"] }));
  await refused(verifier, await token(OLD, { exp: now() - 120 }));
});

test("the cause names what went wrong", async () => {
  const error = await verifier.verify(await token(OLD, { exp: now() - 120 })).catch((e) => e);
  assert.ok(error.cause instanceof errors.JWTExpired);
});

test("thirty seconds of clock skew is allowed and no more", async () => {
  assert.ok(await verifier.verify(await token(OLD, { exp: now() - 20 })));
  await refused(verifier, await token(OLD, { exp: now() - 40 }));
  assert.ok(await verifier.verify(await token(OLD, { iat: now() + 20, nbf: now() + 20 })));
  await refused(verifier, await token(OLD, { iat: now() + 40 }));
});

test("sub, exp and iat are required", async () => {
  await refused(verifier, await token(OLD, { sub: undefined }));
  await refused(verifier, await token(OLD, { exp: undefined }));
  await refused(verifier, await token(OLD, { iat: undefined }));
  await refused(verifier, await token(OLD, { sub: "" }));
});

test("an ID token is not an access token", async () => {
  await refused(verifier, await token(OLD, { nonce: "n" }), /ID token/);
  await refused(verifier, await token(OLD, { at_hash: "h" }), /ID token/);
});

test("a pinned client refuses tokens minted for another", async () => {
  const v = new TokenVerifier({ issuer: ISSUER, audience: AUDIENCE, clientId: "cli", keys });
  assert.ok(await v.verify(await token(OLD, { azp: "cli" })));
  await refused(v, await token(OLD, { azp: "other" }), /wrong client/);
  await refused(v, await token(), /wrong client/);
});

test("garbage and wrong algorithms are refused", async () => {
  await refused(verifier, "");
  await refused(verifier, undefined);
  await refused(verifier, "not.a.jwt!");
  const hs = await new SignJWT({ iss: ISSUER, aud: AUDIENCE, sub: "1", iat: now(), exp: now() + 60 })
    .setProtectedHeader({ alg: "HS256", kid: OLD.kid }).sign(new Uint8Array(32));
  await refused(verifier, hs, /algorithm/);
  const [head, body] = (await token()).split(".");
  await refused(verifier, `${head}.${body}.AAAA`);
  await refused(verifier, await token(OLD, { kid: null }), /no kid/);
});

test("an audience is required to build a verifier", () => {
  assert.throws(() => new TokenVerifier({ issuer: ISSUER, audience: "" }), TypeError);
  assert.throws(() => new TokenVerifier({ issuer: ISSUER, audience: [null, " "] }), TypeError);
});

// --- the keys ----------------------------------------------------------------

test("keys are fetched once and reused", async () => {
  for (let i = 0; i < 3; i++) await verifier.verify(await token());
  assert.equal(endpoint.calls, 1);
});

test("concurrent cold starts share one fetch", async () => {
  const tok = await token();
  await Promise.all([1, 2, 3, 4].map(() => verifier.verify(tok)));
  assert.equal(endpoint.calls, 1);
});

test("a rotated key is picked up by refetching", async () => {
  await verifier.verify(await token());
  clock.now += 10;
  endpoint.keys = [OLD, NEW];
  assert.ok(await verifier.verify(await token(NEW)));
  assert.equal(endpoint.calls, 2);
});

test("forged kids cannot turn every request into a fetch", async () => {
  await verifier.verify(await token());
  clock.now += 10;
  const forged = await makeKey("100000000000000099"); // an old sonyflake: no wait
  for (let i = 0; i < 5; i++) await refused(verifier, await token(forged));
  assert.equal(endpoint.calls, 2, "one refetch for the unknown kid, then the throttle holds");
});

test("with no keys and Zitadel down it is Unavailable, not Invalid", async () => {
  endpoint.fail = true;
  const error = await verifier.verify(await token()).catch((e) => e);
  assert.ok(error instanceof Unavailable);
  assert.ok(error instanceof ZitadelError);
  assert.equal(error.status, 503);
  assert.equal(error.retryAfter, 5);
  await assert.rejects(verifier.verifyOrNull(await token()), Unavailable);
});

test("a down Zitadel is retried no sooner than RETRY_AFTER", async () => {
  endpoint.fail = true;
  for (let i = 0; i < 3; i++) await assert.rejects(verifier.verify(await token()), Unavailable);
  assert.equal(endpoint.calls, 1);
  clock.now += KeySet.RETRY_AFTER;
  endpoint.fail = false;
  assert.ok(await verifier.verify(await token()));
  assert.equal(endpoint.calls, 2);
});

test("a failed refresh keeps serving the keys it had", async () => {
  await verifier.verify(await token());
  clock.now += KeySet.TTL + KeySet.MIN_REFRESH_INTERVAL + 1;
  endpoint.fail = true;
  assert.ok(await verifier.verify(await token()));
  assert.equal(endpoint.calls, 2);
});

test("a key minted moments ago is waited for", async () => {
  const fresh = await makeKey(freshKid());
  endpoint.publishAfter = [3, fresh]; // Zitadel publishes it a beat after signing
  const v = new TokenVerifier({ issuer: ISSUER, audience: AUDIENCE, logger: quiet, publishWait: 3,
    keys: new KeySet("test://jwks2", { fetcher: endpoint.fetch, logger: quiet }) });
  assert.ok(await v.verify(await token(fresh)));
});

test("a fresh kid that never appears is refused after the wait", async () => {
  const fresh = await makeKey(freshKid());
  const v = new TokenVerifier({ issuer: ISSUER, audience: AUDIENCE, logger: quiet, publishWait: 0.6,
    keys: new KeySet("test://jwks3", { fetcher: endpoint.fetch, logger: quiet }) });
  const started = performance.now();
  await refused(v, await token(fresh));
  assert.ok(performance.now() - started < 4000);
});

test("the process-wide set is shared per uri", () => {
  KeySet.reset();
  assert.equal(KeySet.for("https://a/keys"), KeySet.for("https://a/keys"));
  assert.notEqual(KeySet.for("https://a/keys"), KeySet.for("https://b/keys"));
});

test("a verifier built before a reset uses the fresh shared set", async () => {
  KeySet.reset();
  const v = new TokenVerifier({ issuer: ISSUER, audience: AUDIENCE, logger: quiet });
  KeySet.reset();
  KeySet.for(`${ISSUER}/oauth/v2/keys`).put({ keys: [OLD.jwk] });
  assert.ok(await v.verify(await token()));
  KeySet.reset();
});

test("an unreachable issuer is Unavailable for real", async () => {
  KeySet.reset();
  const v = new TokenVerifier({ issuer: "http://127.0.0.1:9", audience: AUDIENCE, logger: quiet });
  await assert.rejects(v.verify(await token()), Unavailable);
  KeySet.reset();
});

// --- ID tokens ---------------------------------------------------------------

const signIn = () => new IdTokenVerifier({ issuer: ISSUER, clientId: "web", keys, logger: quiet });

test("an ID token for this client with the right nonce verifies", async () => {
  assert.equal((await signIn().verify(await token(OLD, { aud: "web", nonce: "abc" }), { nonce: "abc" })).sub, "42");
});

test("an ID token with the wrong or no nonce is refused", async () => {
  const v = signIn();
  await assert.rejects(v.verify(await token(OLD, { aud: "web", nonce: "abc" }), { nonce: "abd" }), /nonce/);
  await assert.rejects(v.verify(await token(OLD, { aud: "web" }), { nonce: "abc" }), /nonce/);
  await assert.rejects(v.verify(await token(OLD, { aud: "web", nonce: "" }), { nonce: "" }), /nonce/);
  await assert.rejects(v.verify(await token(OLD, { aud: "web", nonce: "abc" })), /nonce/);
  assert.equal(await v.verifyOrNull(await token(OLD, { aud: "web", nonce: "abc" }), { nonce: "x" }), null);
});

test("an ID token for another client is refused", async () => {
  const v = signIn();
  await assert.rejects(v.verify(await token(OLD, { aud: "other", nonce: "abc" }), { nonce: "abc" }), Invalid);
  await assert.rejects(v.verify(await token(OLD, { aud: ["web", "other"], azp: "other", nonce: "abc" }), { nonce: "abc" }),
    /wrong client/);
  assert.ok(await v.verify(await token(OLD, { aud: ["web", "other"], azp: "web", nonce: "abc" }), { nonce: "abc" }));
});

test("an ID token still needs a good signature, expiry and sub", async () => {
  const v = signIn();
  const forged = await makeKey(OLD.kid);
  await assert.rejects(v.verify(await token(forged, { aud: "web", nonce: "abc" }), { nonce: "abc" }), Invalid);
  await assert.rejects(v.verify(await token(OLD, { aud: "web", nonce: "abc", exp: now() - 120 }), { nonce: "abc" }), Invalid);
  await assert.rejects(v.verify(await token(OLD, { aud: "web", nonce: "abc", sub: "" }), { nonce: "abc" }), Invalid);
});

// --- claims ------------------------------------------------------------------

test("only a verified address is an address", () => {
  assert.equal(Claims.verifiedEmail({ email: " Ann@Example.com ", email_verified: true }), "ann@example.com");
  assert.equal(Claims.verifiedEmail({ email: "ann@example.com", email_verified: "true" }), null);
  assert.equal(Claims.verifiedEmail({ email: "ann@example.com" }), null);
  assert.equal(Claims.verifiedEmail({ email: "", email_verified: true }), null);
  assert.equal(Claims.verifiedEmail(null), null);
});

test("actor and client", () => {
  assert.equal(Claims.actor({ sub: "1" }), null);
  assert.equal(Claims.actor({ act: { sub: "svc" } }), "svc");
  assert.equal(Claims.actor({ act: "svc" }), "");
  assert.equal(Claims.actor({ act: {} }), "");
  assert.equal(Claims.client({ [Claims.CLIENT]: "acme" }), "acme");
  assert.equal(Claims.client({}), null);
});

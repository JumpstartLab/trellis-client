// Checking that a Zitadel token is genuine, done the same way everywhere
// (identity#53). The JavaScript port of the Ruby gem's Trellis::Zitadel in this
// repo: the same rules, the same key handling, the same split between a token
// that is not genuine (Invalid, answer 401) and Zitadel being unreachable with
// no keys cached (Unavailable, answer 503 with Retry-After).
//
//   const VERIFIER = new TokenVerifier({ issuer: "https://identity.jumpstartlab.com",
//                                        audience: process.env.ZITADEL_PROJECT_ID });
//   const claims = await VERIFIER.verify(bearer);
//   Claims.verifiedEmail(claims);
//
// Authentication only: whether a token is genuine, unexpired and meant for
// this app. Who may do what stays in each app.

import { importJWK, jwtVerify, decodeProtectedHeader } from "jose";
import { timingSafeEqual } from "node:crypto";

// --- errors ------------------------------------------------------------------

// Any refusal. Code that catches only ZitadelError fails closed.
export class ZitadelError extends Error {
  constructor(message, options) {
    super(message, options);
    this.name = this.constructor.name;
  }
}

// A token that is not genuine, or not for us. Answer 401. When jose's error
// caused it, that error is `cause` (e.g. code ERR_JWT_EXPIRED).
export class Invalid extends ZitadelError {
  get status() { return 401; }
}

// There is no key set to check against: Zitadel unreachable and nothing cached.
// Answer 503 with `Retry-After: retryAfter`, not 401.
export class Unavailable extends ZitadelError {
  get status() { return 503; }
  get retryAfter() { return KeySet.RETRY_AFTER; }
}

const defaultLogger = { info() {}, warn: (...args) => console.warn(...args) };

// --- keys --------------------------------------------------------------------

// The issuer's signing keys (JWKS), shared by every verifier in the process.
// The same rules as the Ruby KeySet:
//
// - Fresh for TTL. Past it, one caller refreshes while the others keep serving
//   the set they have (stale-while-revalidate); only a cold start with no set
//   at all waits.
// - A token naming a key we don't have refetches, but at most once per
//   UNKNOWN_KID_INTERVAL: the endpoints are public, and a forged token with a
//   made-up kid must not turn every request into a call to Zitadel.
// - A failed fetch keeps the old set and serves it. With no set, it raises
//   Unavailable, and is retried no sooner than RETRY_AFTER.
// - Single-flight: one fetch at a time, bounded by FETCH_TIMEOUT_MS.
export class KeySet {
  static TTL = 300;
  static UNKNOWN_KID_INTERVAL = 5;
  static POLL_INTERVAL = 0.5;
  static MIN_REFRESH_INTERVAL = 30;
  static RETRY_AFTER = 5;
  static FETCH_TIMEOUT_MS = 5000;

  static #registry = new Map();

  // The process-wide set for `uri`.
  static for(uri, options = {}) {
    if (!KeySet.#registry.has(uri)) KeySet.#registry.set(uri, new KeySet(uri, options));
    return KeySet.#registry.get(uri);
  }

  static reset() { KeySet.#registry.clear(); }

  #fetcher;
  #clock;
  #logger;
  #state = null; // { jwks, fetchedAt, attemptedAt }
  #inflight = null;

  // `fetcher` returns (a promise of) a parsed JWKS; tests pass one. `clock`
  // returns seconds.
  constructor(uri, { fetcher, clock, logger } = {}) {
    this.uri = uri;
    this.#fetcher = fetcher || (() => this.#download());
    this.#clock = clock || (() => performance.now() / 1000);
    this.#logger = logger || defaultLogger;
  }

  // The key set. `refresh: true` asks for a refetch because a token named a key
  // this set lacks; it happens only if one hasn't just been tried
  // (`refresh: "poll"`: the shorter POLL_INTERVAL).
  async keys({ refresh = false } = {}) {
    const entry = this.#state;
    if (entry?.jwks) {
      if (!this.#due(entry, refresh) || this.#inflight) return entry.jwks;
      return this.#fetchInto(entry);
    }
    if (this.#inflight) {
      await this.#inflight.catch(() => {});
      return KeySet.#orUnavailable(this.#state);
    }
    if (!this.#due(entry, refresh)) return KeySet.#orUnavailable(entry);
    return this.#fetchInto(entry);
  }

  // Tests and consoles: put a set in place, optionally `age` seconds old.
  put(jwks, { age = 0 } = {}) {
    const at = this.#clock() - age;
    this.#state = { jwks, fetchedAt: at, attemptedAt: at };
  }

  clear() { this.#state = null; }

  #due(entry, refresh) {
    if (!entry) return true;
    const sinceAttempt = this.#clock() - entry.attemptedAt;
    if (!entry.jwks) return sinceAttempt >= KeySet.RETRY_AFTER;
    if (refresh) return sinceAttempt >= (refresh === "poll" ? KeySet.POLL_INTERVAL : KeySet.UNKNOWN_KID_INTERVAL);
    return this.#clock() - entry.fetchedAt >= KeySet.TTL && sinceAttempt >= KeySet.MIN_REFRESH_INTERVAL;
  }

  static #orUnavailable(entry) {
    if (entry?.jwks) return entry.jwks;
    throw new Unavailable("JWKS unavailable");
  }

  #fetchInto(previous) {
    this.#inflight = (async () => {
      let jwks;
      try {
        jwks = await this.#fetcher();
        if (!jwks || !Array.isArray(jwks.keys)) throw new ZitadelError("JWKS has no keys array");
      } catch (error) {
        const stale = previous?.jwks || null;
        this.#state = { jwks: stale, fetchedAt: previous?.fetchedAt ?? null, attemptedAt: this.#clock() };
        this.#logger.warn(`zitadel.jwks fetch failed stale=${stale ? "served" : "none"} error=${error.message}`);
        if (stale) return stale;
        throw new Unavailable(error.message, { cause: error });
      }
      const now = this.#clock();
      this.#state = { jwks, fetchedAt: now, attemptedAt: now };
      this.#logger.info(`zitadel.jwks fetch ok keys=${jwks.keys.length}`);
      return jwks;
    })().finally(() => { this.#inflight = null; });
    return this.#inflight;
  }

  async #download() {
    let response;
    try {
      response = await fetch(this.uri, { signal: AbortSignal.timeout(KeySet.FETCH_TIMEOUT_MS) });
    } catch (error) {
      throw new ZitadelError(`JWKS unreachable: ${error.name}`, { cause: error });
    }
    if (!response.ok) throw new ZitadelError(`JWKS fetch failed: HTTP ${response.status}`);
    try {
      return await response.json();
    } catch (error) {
      throw new ZitadelError(`JWKS parse failed: ${error.message}`, { cause: error });
    }
  }
}

// --- verifiers ---------------------------------------------------------------

const LEEWAY = 30;
const ID_TOKEN_CLAIMS = ["nonce", "at_hash"];
const REQUIRED_CLAIMS = ["exp", "iat", "sub"];
const JWT_SHAPE = /^[\w-]+\.[\w-]+\.[\w-]+$/;
const FRESH_KID_WINDOW = 60;
const PUBLISH_WAIT = 5;
const PUBLISH_POLL_MS = 500;
// Zitadel ids are sonyflakes: the bits above the low 24 count 10 ms ticks since
// this epoch (2019-04-29 UTC), so a kid says when its key was minted.
const ZITADEL_ID_EPOCH = Date.UTC(2019, 3, 29) / 1000;

const importedKeys = new WeakMap();
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Is this a genuine Zitadel access token, meant for this app? RS256 against the
// issuer's keys (KeySet), then:
//
// - iss is the issuer; aud includes one of `audience` (a project id, or a
//   list); exp and nbf hold, with LEEWAY seconds of clock skew;
// - exp, iat and sub are present, iat is not in the future, sub is a
//   non-empty string;
// - it is not an ID token (it carries nonce or at_hash): ID tokens prove a
//   sign-in to the app that asked for one, not access to anyone else;
// - azp is `clientId`, when one is pinned.
//
// A key Zitadel minted moments ago may not be published yet: it signs with a
// key the moment it creates it, and the key reaches /oauth/v2/keys a beat
// later. A token under a kid minted in the last FRESH_KID_WINDOW therefore
// waits up to `publishWait` seconds for it. Any other unknown kid is refused
// at once.
export class TokenVerifier {
  #clientId;
  #injectedKeys;
  #jwksUri;
  #logger;
  #publishWait;

  constructor({ issuer, audience, clientId = null, jwksUri = null, keys = null, logger = null,
                publishWait = PUBLISH_WAIT }) {
    this.issuer = String(issuer ?? "").replace(/\/+$/, "");
    const values = Array.isArray(audience) ? audience : [audience];
    this.audiences = values.filter((a) => a != null).map((a) => String(a).trim()).filter(Boolean);
    if (this.audiences.length === 0) throw new TypeError("a TokenVerifier needs at least one audience");
    this.#clientId = clientId == null ? null : String(clientId);
    // Injected keys are kept; otherwise the process-wide set is looked up on
    // each use, so KeySet.reset() reaches verifiers built earlier too.
    this.#injectedKeys = keys;
    this.#jwksUri = jwksUri || `${this.issuer}/oauth/v2/keys`;
    this.#logger = logger || defaultLogger;
    this.#publishWait = publishWait;
  }

  // The token's claims. Rejects with Invalid (answer 401) or Unavailable (503).
  async verify(token) {
    const claims = await this._decode(token);
    TokenVerifier._check(commonProblem(claims) || this.#accessProblem(claims));
    return claims;
  }

  // The claims, or null for any token that doesn't verify. Unavailable still
  // rejects: "Zitadel is down" is not "this token is forged".
  async verifyOrNull(token) {
    try {
      return await this.verify(token);
    } catch (error) {
      if (error instanceof Invalid) return null;
      throw error;
    }
  }

  async _decode(token) {
    const kid = TokenVerifier.#kid(token);
    const keys = this.#injectedKeys || KeySet.for(this.#jwksUri, { logger: this.#logger });
    let jwk = find(await keys.keys(), kid);
    if (!jwk) jwk = find(await keys.keys({ refresh: true }), kid);
    if (!jwk && freshKid(kid)) {
      const deadline = performance.now() + this.#publishWait * 1000;
      while (!jwk && performance.now() < deadline) {
        await sleep(PUBLISH_POLL_MS);
        jwk = find(await keys.keys({ refresh: "poll" }), kid);
      }
      if (jwk) this.#logger.info("zitadel.jwks kid appeared after a wait");
    }
    if (!jwk) throw new Invalid("unknown signing key");

    try {
      let key = importedKeys.get(jwk);
      if (!key) {
        key = await importJWK(jwk, "RS256");
        importedKeys.set(jwk, key);
      }
      const { payload } = await jwtVerify(token, key, {
        algorithms: ["RS256"], issuer: this.issuer, audience: this.audiences,
        clockTolerance: LEEWAY, requiredClaims: REQUIRED_CLAIMS,
      });
      return payload;
    } catch (error) {
      throw new Invalid(error.message, { cause: error });
    }
  }

  static _check(problem) {
    if (problem) throw new Invalid(problem);
  }

  static #kid(token) {
    if (typeof token !== "string" || !JWT_SHAPE.test(token)) throw new Invalid("not a JWT");
    let header;
    try {
      header = decodeProtectedHeader(token);
    } catch (error) {
      throw new Invalid(error.message, { cause: error });
    }
    if (header.alg !== "RS256") throw new Invalid("unsupported algorithm");
    if (typeof header.kid !== "string" || !header.kid) throw new Invalid("token has no kid");
    return header.kid;
  }

  #accessProblem(claims) {
    if (ID_TOKEN_CLAIMS.some((name) => Object.hasOwn(claims, name))) return "an ID token is not an access token";
    if (this.#clientId !== null && String(claims.azp ?? "") !== this.#clientId) return "wrong client";
    return null;
  }
}

// Checks the ID token an app receives at the end of its own sign-in (the
// authorization-code flow): the proof that this person just signed in to this
// app. Not for bearer tokens on an API; TokenVerifier refuses ID tokens.
//
//   const SIGN_IN = new IdTokenVerifier({ issuer, clientId: process.env.OIDC_CLIENT_ID });
//   const claims = await SIGN_IN.verify(tokens.id_token, { nonce: sessionNonce });
//
// The same signature, issuer, expiry and key handling as TokenVerifier, then:
// aud includes the client id (and, when aud names more than one party, azp is
// the client id), sub and iat hold, and the nonce matches the one this sign-in
// started with, compared in constant time.
export class IdTokenVerifier extends TokenVerifier {
  #expectedClient;

  constructor({ issuer, clientId, ...options }) {
    super({ ...options, issuer, audience: clientId });
    this.#expectedClient = String(clientId);
  }

  async verify(token, { nonce } = {}) {
    const claims = await this._decode(token);
    TokenVerifier._check(commonProblem(claims) || this.#idProblem(claims, nonce));
    return claims;
  }

  async verifyOrNull(token, { nonce } = {}) {
    try {
      return await this.verify(token, { nonce });
    } catch (error) {
      if (error instanceof Invalid) return null;
      throw error;
    }
  }

  #idProblem(claims, nonce) {
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (audiences.length > 1 && String(claims.azp ?? "") !== this.#expectedClient) return "wrong client";
    const expected = Buffer.from(String(nonce ?? ""));
    const actual = Buffer.from(String(claims.nonce ?? ""));
    if (expected.length === 0 || actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
      return "nonce mismatch";
    }
    return null;
  }
}

// What any Zitadel token must satisfy, access or ID.
function commonProblem(claims) {
  const { iat, sub } = claims;
  if (typeof iat !== "number" || !Number.isFinite(iat) || iat > Date.now() / 1000 + LEEWAY) return "invalid iat";
  if (typeof sub !== "string" || sub === "") return "invalid sub";
  return null;
}

function find(jwks, kid) {
  return (jwks?.keys || []).find((key) => key && key.kid === kid) || null;
}

function freshKid(kid) {
  if (!/^\d{15,20}$/.test(kid)) return false;
  const minted = ZITADEL_ID_EPOCH + Number(BigInt(kid) >> 24n) / 100;
  const age = Date.now() / 1000 - minted;
  return age >= -5 && age <= FRESH_KID_WINDOW;
}

// --- claims ------------------------------------------------------------------

// Reading a verified token's claims the way the fleet agreed to.
export const Claims = Object.freeze({
  CLIENT: "urn:jumpstartlab:client",

  // The address, only when Zitadel says it is verified. A user can set their
  // email to anything until they confirm it, so every rule keyed on an address
  // must use this. Missing email_verified means no.
  verifiedEmail(claims) {
    if (!claims || typeof claims !== "object" || claims.email_verified !== true) return null;
    const email = String(claims.email ?? "").trim().toLowerCase();
    return email || null;
  },

  // The immediate actor of an exchanged (RFC 8693) token: the top-level
  // act.sub. null when there is no act claim (a direct sign-in). A malformed
  // act yields "", which no allowlist matches, so it is refused rather than
  // mistaken for a direct sign-in.
  actor(claims) {
    if (!claims || typeof claims !== "object" || !Object.hasOwn(claims, "act")) return null;
    const { act } = claims;
    return act && typeof act === "object" && !Array.isArray(act) ? String(act.sub ?? "") : "";
  },

  // The tenant the caller belongs to (identity's stampClient action).
  client(claims) {
    const value = claims && typeof claims === "object" ? String(claims[Claims.CLIENT] ?? "") : "";
    return value || null;
  },
});

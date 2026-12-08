import type { JWTPayload } from "jose";

export type Claims = JWTPayload & Record<string, unknown>;
export interface Jwks { keys: Array<Record<string, unknown>> }
export interface Logger { info(message: string): void; warn(message: string): void }

/** Any refusal. Code that catches only ZitadelError fails closed. */
export class ZitadelError extends Error {}
/** A token that is not genuine, or not for us. Answer 401. `cause` is jose's error, when it was one. */
export class Invalid extends ZitadelError { readonly status: 401 }
/** Zitadel unreachable and no keys cached. Answer 503 with `Retry-After: retryAfter`. */
export class Unavailable extends ZitadelError { readonly status: 503; readonly retryAfter: number }

export class KeySet {
  static readonly TTL: number;
  static readonly UNKNOWN_KID_INTERVAL: number;
  static readonly POLL_INTERVAL: number;
  static readonly MIN_REFRESH_INTERVAL: number;
  static readonly RETRY_AFTER: number;
  static readonly FETCH_TIMEOUT_MS: number;
  /** The process-wide set for `uri`. */
  static for(uri: string, options?: { logger?: Logger }): KeySet;
  static reset(): void;
  readonly uri: string;
  constructor(uri: string, options?: { fetcher?: () => Jwks | Promise<Jwks>; clock?: () => number; logger?: Logger });
  keys(options?: { refresh?: boolean | "poll" }): Promise<Jwks>;
  put(jwks: Jwks, options?: { age?: number }): void;
  clear(): void;
}

export interface TokenVerifierOptions {
  issuer: string;
  /** A project id, or several: a token for any of them is accepted. */
  audience: string | string[];
  /** Pin azp to this client (e.g. a CLI's client id). */
  clientId?: string | null;
  jwksUri?: string | null;
  keys?: KeySet | null;
  logger?: Logger | null;
  publishWait?: number;
}

export class TokenVerifier {
  readonly issuer: string;
  readonly audiences: string[];
  constructor(options: TokenVerifierOptions);
  /** The claims. Rejects with Invalid (401) or Unavailable (503). */
  verify(token: string): Promise<Claims>;
  /** The claims, or null for a token that doesn't verify. Unavailable still rejects. */
  verifyOrNull(token: string): Promise<Claims | null>;
}

export interface IdTokenVerifierOptions extends Omit<TokenVerifierOptions, "audience" | "clientId"> {
  clientId: string;
}

export class IdTokenVerifier {
  readonly issuer: string;
  readonly audiences: string[];
  constructor(options: IdTokenVerifierOptions);
  verify(token: string, options: { nonce: string }): Promise<Claims>;
  verifyOrNull(token: string, options: { nonce: string }): Promise<Claims | null>;
}

export const Claims: {
  readonly CLIENT: "urn:jumpstartlab:client";
  verifiedEmail(claims: unknown): string | null;
  actor(claims: unknown): string | null;
  client(claims: unknown): string | null;
};

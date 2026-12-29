import type { PersistentSession } from '../../types.js';
/**
 * Per-session single-flight for token refresh.
 *
 * Authorization servers that rotate refresh tokens (RFC 9700 §4.14.2, OAuth 2.1 §4.3.1) treat a
 * second use of a redeemed refresh token as a replay and revoke the whole authorization
 * (OpenIddict does this once its reuse leeway has passed). Without coordination, every request
 * that finds the access token expired sends the same refresh token. Requests of one session can
 * run on different server instances (serverless, horizontal scaling), so an in-process lock is
 * not enough: the lock lives next to the persistent session, in the storage driver.
 *
 * Only the unstorage `redis` driver offers an atomic "set if absent" (`SET NX PX`). With any other
 * driver (memory, fs, …) no lock is taken; requests of one process still share a single refresh
 * (`inFlightRefreshes` in ./session).
 */
/** How long a lock is held at most. Covers the token request plus the storage write retries. */
export declare const REFRESH_LOCK_TTL_MS = 10000;
/** How long a request waits for a concurrent refresh before giving up. Longer than the lock TTL. */
export declare const REFRESH_LOCK_WAIT_MS = 12000;
/**
 * Upper bound of the refresh request to the token endpoint (headers and body). Shorter than the
 * lock TTL, so the holder finishes or gives up before another instance can take the lock over and
 * send the same refresh token.
 */
export declare const REFRESH_REQUEST_TIMEOUT_MS = 8000;
/**
 * How long `GET /api/_auth/session` waits for a concurrent refresh. Shorter than the others: when it
 * runs out, the endpoint answers with the cookie session instead of an error (see session.get).
 */
export declare const SESSION_FETCH_REFRESH_WAIT_MS = 3000;
/** Interval between attempts while waiting. */
export declare const REFRESH_LOCK_POLL_MS = 100;
/** The subset of the ioredis client (`Redis` or `Cluster`) used for the lock. */
export interface RedisLockClient {
    set: (key: string, value: string, px: 'PX', milliseconds: number, nx: 'NX') => Promise<string | null>;
    eval: (script: string, numberOfKeys: number, ...args: string[]) => Promise<unknown>;
}
export interface RefreshLockTiming {
    ttlMs: number;
    waitMs: number;
    pollMs: number;
}
export type RefreshCoordination = 
/** The storage driver cannot lock. Refresh without coordination (previous behavior). */
{
    kind: 'unlocked';
}
/** This request holds the lock and the stored refresh token is still the one it read. */
 | {
    kind: 'locked';
    persistentSession: PersistentSession;
    release: () => Promise<void>;
}
/** Another request already rotated the refresh token. Do not send the old one. */
 | {
    kind: 'refreshed';
    persistentSession: PersistentSession;
}
/** The persistent session disappeared (a concurrent refresh failed and cleared the session). */
 | {
    kind: 'gone';
};
export declare class RefreshLockTimeoutError extends Error {
    constructor(waitMs: number);
}
interface RedisLock {
    key: string;
    client: RedisLockClient;
}
/**
 * Resolves the redis client behind the `oidc` storage mount, or `undefined` when the mount does
 * not use the unstorage `redis` driver.
 */
export declare function resolveRedisLock(sessionId: string): RedisLock | undefined;
export declare function sameRefreshToken(a: PersistentSession, b: PersistentSession): boolean;
/**
 * Makes sure only one request per session sends the refresh token.
 *
 * @param sessionId The h3 session id (the key of the persistent session).
 * @param seen The persistent session the caller read before deciding to refresh.
 * @param onReleaseError Called when releasing the lock fails (the TTL removes it anyway).
 */
export declare function coordinateRefresh(sessionId: string, seen: PersistentSession, onReleaseError: (error: unknown) => void, timing?: RefreshLockTiming): Promise<RefreshCoordination>;
export {};

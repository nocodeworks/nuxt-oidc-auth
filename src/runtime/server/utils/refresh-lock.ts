import type { PersistentSession } from '../../types'
import { useStorage } from 'nitropack/runtime'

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
export const REFRESH_LOCK_TTL_MS = 10_000
/** How long a request waits for a concurrent refresh before giving up. Longer than the lock TTL. */
export const REFRESH_LOCK_WAIT_MS = 12_000
/**
 * Upper bound of the refresh request to the token endpoint (headers and body). Shorter than the
 * lock TTL, so the holder finishes or gives up before another instance can take the lock over and
 * send the same refresh token.
 */
export const REFRESH_REQUEST_TIMEOUT_MS = 8_000
/**
 * How long `GET /api/_auth/session` waits for a concurrent refresh. Shorter than the others: when it
 * runs out, the endpoint answers with the cookie session instead of an error (see session.get).
 */
export const SESSION_FETCH_REFRESH_WAIT_MS = 3_000
/** Interval between attempts while waiting. */
export const REFRESH_LOCK_POLL_MS = 100

const STORAGE_BASE = 'oidc'
const LOCK_KEY_SEGMENT = 'refresh-lock'

// Compare-and-delete: release the lock only if this request still owns it
// (https://redis.io/docs/latest/develop/clients/patterns/distributed-locks/).
const RELEASE_SCRIPT =
  'if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) else return 0 end'

/** The subset of the ioredis client (`Redis` or `Cluster`) used for the lock. */
export interface RedisLockClient {
  set: (
    key: string,
    value: string,
    px: 'PX',
    milliseconds: number,
    nx: 'NX',
  ) => Promise<string | null>
  eval: (script: string, numberOfKeys: number, ...args: string[]) => Promise<unknown>
}

interface RedisLikeDriver {
  name?: string
  options?: { base?: string }
  getInstance?: () => unknown
}

export interface RefreshLockTiming {
  ttlMs: number
  waitMs: number
  pollMs: number
}

const DEFAULT_TIMING: RefreshLockTiming = {
  ttlMs: REFRESH_LOCK_TTL_MS,
  waitMs: REFRESH_LOCK_WAIT_MS,
  pollMs: REFRESH_LOCK_POLL_MS,
}

export type RefreshCoordination =
  /** The storage driver cannot lock. Refresh without coordination (previous behavior). */
  | { kind: 'unlocked' }
  /** This request holds the lock and the stored refresh token is still the one it read. */
  | { kind: 'locked'; persistentSession: PersistentSession; release: () => Promise<void> }
  /** Another request already rotated the refresh token. Do not send the old one. */
  | { kind: 'refreshed'; persistentSession: PersistentSession }
  /** The persistent session disappeared (a concurrent refresh failed and cleared the session). */
  | { kind: 'gone' }

export class RefreshLockTimeoutError extends Error {
  constructor(waitMs: number) {
    super(`Timed out after ${waitMs} ms waiting for a concurrent token refresh`)
    this.name = 'RefreshLockTimeoutError'
  }
}

interface RedisLock {
  key: string
  client: RedisLockClient
}

/**
 * Resolves the redis client behind the `oidc` storage mount, or `undefined` when the mount does
 * not use the unstorage `redis` driver.
 */
export function resolveRedisLock(sessionId: string): RedisLock | undefined {
  const root = useStorage() as { getMount?: (key: string) => { driver?: RedisLikeDriver } }
  if (typeof root.getMount !== 'function') return undefined
  const driver = root.getMount(STORAGE_BASE)?.driver
  if (driver?.name !== 'redis' || typeof driver.getInstance !== 'function') return undefined
  const client = driver.getInstance() as RedisLockClient
  // Keep the lock key inside the driver's key prefix, next to the persistent session it guards.
  const base = (driver.options?.base || '').replace(/:$/, '')
  const key = [base, LOCK_KEY_SEGMENT, sessionId].filter(Boolean).join(':')
  return { key, client }
}

export function sameRefreshToken(a: PersistentSession, b: PersistentSession) {
  // Every write encrypts with a fresh IV, so a rewritten session never has the same ciphertext.
  return (
    a.refreshToken?.encryptedToken === b.refreshToken?.encryptedToken &&
    a.refreshToken?.iv === b.refreshToken?.iv
  )
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

/**
 * Makes sure only one request per session sends the refresh token.
 *
 * @param sessionId The h3 session id (the key of the persistent session).
 * @param seen The persistent session the caller read before deciding to refresh.
 * @param onReleaseError Called when releasing the lock fails (the TTL removes it anyway).
 */
export async function coordinateRefresh(
  sessionId: string,
  seen: PersistentSession,
  onReleaseError: (error: unknown) => void,
  timing: RefreshLockTiming = DEFAULT_TIMING,
): Promise<RefreshCoordination> {
  const lock = resolveRedisLock(sessionId)
  if (!lock) return { kind: 'unlocked' }

  const token = globalThis.crypto.randomUUID()
  const release = async () => {
    try {
      await lock.client.eval(RELEASE_SCRIPT, 1, lock.key, token)
    } catch (error) {
      onReleaseError(error)
    }
  }
  const storage = useStorage(STORAGE_BASE)
  const deadline = Date.now() + timing.waitMs

  for (;;) {
    const acquired = (await lock.client.set(lock.key, token, 'PX', timing.ttlMs, 'NX')) === 'OK'
    // Read after the lock attempt: a holder writes the session before it releases the lock.
    const current = (await storage.getItem<PersistentSession>(
      sessionId,
    )) as PersistentSession | null
    if (!current?.refreshToken) {
      if (acquired) await release()
      return { kind: 'gone' }
    }
    if (!sameRefreshToken(seen, current)) {
      if (acquired) await release()
      return { kind: 'refreshed', persistentSession: current }
    }
    if (acquired) return { kind: 'locked', persistentSession: current, release }
    if (Date.now() >= deadline) throw new RefreshLockTimeoutError(timing.waitMs)
    await sleep(timing.pollMs)
  }
}

/**
 * Refresh single-flight tests
 *
 * Runs the real session utils on h3 with an in-memory storage, a stubbed token endpoint and a
 * fake unstorage `redis` driver (SET NX PX + compare-and-delete EVAL), and checks that concurrent
 * requests of one session send the refresh token only once.
 */

import { createApp, eventHandler, toWebHandler } from 'h3'
import type * as OidcUtils from '../../../src/runtime/server/utils/oidc'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const TOKEN_KEY = btoa('0123456789abcdef0123456789abcdef')
const TOKEN_URL = 'https://op.example.com/connect/token'
const REDIS_BASE = 'app:oidc'

class FakeRedis {
  values = new Map<string, { value: string; expiresAt: number }>()
  failEval = false

  private live(key: string) {
    const entry = this.values.get(key)
    if (entry && entry.expiresAt <= Date.now()) this.values.delete(key)
    return this.values.get(key)
  }

  sets = 0

  async set(key: string, value: string, px: string, ms: number, nx: string) {
    expect([px, nx]).toEqual(['PX', 'NX'])
    this.sets++
    if (this.live(key)) return null
    this.values.set(key, { value, expiresAt: Date.now() + ms })
    return 'OK'
  }

  async eval(script: string, numberOfKeys: number, key: string, token: string) {
    if (this.failEval) throw new Error('connection reset')
    expect(numberOfKeys).toBe(1)
    expect(script).toContain('redis.call("get", KEYS[1]) == ARGV[1]')
    if (this.live(key)?.value !== token) return 0
    this.values.delete(key)
    return 1
  }
}

const mocks = vi.hoisted(() => ({
  storage: new Map<string, any>(),
  fetch: vi.fn<(url: string, options: any) => Promise<any>>(),
  setItemFailures: 0,
  removeItemFailures: 0,
  driver: undefined as Record<string, unknown> | undefined,
  logger: {
    info: vi.fn<(message: string) => void>(),
    warn: vi.fn<(message: string) => void>(),
    error: vi.fn<(message: string) => void>(),
    debug: vi.fn<(message: string) => void>(),
  },
}))

vi.mock('#imports', () => ({
  useRuntimeConfig: () => ({
    oidc: {
      session: { expirationCheck: true, automaticRefresh: true },
      providers: {
        'member-view': {
          clientId: 'client',
          baseUrl: 'https://op.example.com',
          tokenUrl: TOKEN_URL,
        },
      },
    },
  }),
}))
vi.mock('nitropack/runtime', () => ({
  useStorage: (base?: string) => {
    if (base === undefined) {
      return { getMount: (key: string) => ({ base: `${key}:`, driver: mocks.driver }) }
    }
    expect(base).toBe('oidc')
    return {
      // Like a real redis driver, every read deserializes a fresh copy.
      getItem: async (key: string) =>
        mocks.storage.has(key) ? JSON.parse(JSON.stringify(mocks.storage.get(key))) : null,
      setItem: async (key: string, value: unknown) => {
        if (mocks.setItemFailures > 0) {
          mocks.setItemFailures--
          throw new Error('redis unavailable')
        }
        mocks.storage.set(key, JSON.parse(JSON.stringify(value)))
      },
      removeItem: async (key: string) => {
        if (mocks.removeItemFailures > 0) {
          mocks.removeItemFailures--
          throw new Error('redis unavailable')
        }
        mocks.storage.delete(key)
      },
    }
  },
}))
vi.mock('ofetch', () => ({ ofetch: mocks.fetch }))
vi.mock('../../../src/runtime/server/utils/oidc', async (importOriginal) => ({
  ...(await importOriginal<typeof OidcUtils>()),
  useOidcLogger: () => mocks.logger,
}))

process.env.NUXT_OIDC_SESSION_SECRET = 'session-secret-session-secret-session-secret'
process.env.NUXT_OIDC_TOKEN_KEY = TOKEN_KEY

const { getUserSession, getUserSessionId, setUserSession } =
  await import('../../../src/runtime/server/utils/session')
const { decryptToken, encryptToken } = await import('../../../src/runtime/server/utils/security')
const { default: sessionHandler } = await import('../../../src/runtime/server/api/session.get')
const {
  coordinateRefresh,
  REFRESH_LOCK_TTL_MS,
  REFRESH_REQUEST_TIMEOUT_MS,
  RefreshLockTimeoutError,
} = await import('../../../src/runtime/server/utils/refresh-lock')

const now = () => Math.trunc(Date.now() / 1000)

function jwt(payload: Record<string, unknown>) {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${encode({ alg: 'RS256', typ: 'JWT' })}.${encode(payload)}.c2ln`
}

let issued = 0
function tokenResponse() {
  issued++
  return {
    access_token: jwt({ exp: now() + 3600, iat: now(), jti: String(issued) }),
    refresh_token: `refresh-${issued}`,
    expires_in: '3600',
    token_type: 'Bearer',
  }
}

const app = createApp()
app.use(
  '/signin',
  eventHandler(async (event) => {
    const exp = now() - 60
    await setUserSession(event, { provider: 'member-view', canRefresh: true, expireAt: exp } as any)
    mocks.storage.set(await getUserSessionId(event), {
      createdAt: new Date(),
      updatedAt: new Date(),
      exp,
      iat: exp - 3600,
      accessToken: await encryptToken('access-0', TOKEN_KEY),
      refreshToken: await encryptToken('refresh-0', TOKEN_KEY),
    })
    return 'ok'
  }),
)
app.use(
  '/session',
  eventHandler(async (event) => {
    const session = await getUserSession(event)
    return { expireAt: session.expireAt, updatedAt: session.updatedAt }
  }),
)
app.use('/api/_auth/session', sessionHandler)
const handle = toWebHandler(app)

async function signIn() {
  const res = await handle(new Request('http://localhost/signin'))
  return res.headers
    .getSetCookie()
    .filter((cookie) => cookie.startsWith('nuxt-oidc-auth='))
    .at(-1)!
    .split(';')[0]!
}

const call = (cookie: string) =>
  handle(new Request('http://localhost/session', { headers: { cookie } }))
const fetchSession = (cookie: string) =>
  handle(new Request('http://localhost/api/_auth/session', { headers: { cookie } }))
const clearsCookie = (res: Response) =>
  res.headers.getSetCookie().some((cookie) => /^nuxt-oidc-auth=;/.test(cookie))

/** Runs `request` with fake timers, advancing them until it settles. Returns the elapsed time. */
async function settleWithFakeTimers(request: () => Promise<Response>) {
  vi.useFakeTimers({ toFake: ['setTimeout', 'Date'] })
  const started = Date.now()
  let settled = false
  const pending = request().finally(() => (settled = true))
  // Advance in small steps so the real async work between polls (crypto, h3) can run.
  for (let elapsed = 0; !settled && elapsed < 20_000; elapsed += 100) {
    await vi.advanceTimersByTimeAsync(100)
  }
  const res = await pending
  return { res, elapsed: Date.now() - started }
}

const sessionId = () => [...mocks.storage.keys()][0]!
const stored = () => mocks.storage.get(sessionId())
const storedRefreshToken = async () => await decryptToken(stored().refreshToken, TOKEN_KEY)
const sentRefreshTokens = () =>
  mocks.fetch.mock.calls.map(([, options]) =>
    new URLSearchParams(options.body).get('refresh_token'),
  )
const lockKey = () => `${REDIS_BASE}:refresh-lock:${sessionId()}`

function useRedis() {
  const redis = new FakeRedis()
  mocks.driver = { name: 'redis', options: { base: `${REDIS_BASE}:` }, getInstance: () => redis }
  return redis
}

/** Token endpoint that answers only when the returned function is called. */
function gatedTokenEndpoint() {
  let open!: () => void
  const gate = new Promise<void>((resolve) => (open = resolve))
  mocks.fetch.mockImplementation(async () => {
    await gate
    return tokenResponse()
  })
  return open
}

const tick = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

beforeEach(() => {
  mocks.storage.clear()
  mocks.fetch.mockReset()
  mocks.fetch.mockImplementation(async () => tokenResponse())
  mocks.setItemFailures = 0
  mocks.removeItemFailures = 0
  mocks.driver = undefined
  for (const fn of Object.values(mocks.logger)) fn.mockReset()
  issued = 0
})

afterEach(() => {
  vi.useRealTimers()
})

describe('refresh single-flight with the redis driver', () => {
  it('sends the refresh token once for concurrent requests and both adopt the new tokens', async () => {
    const redis = useRedis()
    const cookie = await signIn()
    const open = gatedTokenEndpoint()

    const first = call(cookie)
    const second = call(cookie)
    await tick(250)
    open()
    const [a, b] = await Promise.all([first, second])

    expect([a.status, b.status]).toEqual([200, 200])
    expect(sentRefreshTokens()).toEqual(['refresh-0'])
    expect(await storedRefreshToken()).toBe('refresh-1')
    // Both responses carry the refreshed expiry in the session cookie.
    const bodies = await Promise.all([a.json(), b.json()])
    expect(bodies[0].expireAt).toBe(stored().exp)
    expect(bodies[1].expireAt).toBe(stored().exp)
    expect(b.headers.getSetCookie().some((c) => c.startsWith('nuxt-oidc-auth='))).toBe(true)
    // The lock is released once the tokens are stored.
    expect(redis.values.has(lockKey())).toBe(false)
    // The second request of this process joins the running refresh instead of polling the lock.
    expect(mocks.logger.info).toHaveBeenCalledWith(
      '[member-view] Joining the token refresh running in this process',
    )
    expect(redis.sets).toBe(1)
  })

  it('sends the rotated refresh token on the next refresh, not the redeemed one', async () => {
    useRedis()
    const cookie = await signIn()
    expect((await call(cookie)).status).toBe(200)
    stored().exp = now() - 1

    expect((await call(cookie)).status).toBe(200)
    expect(sentRefreshTokens()).toEqual(['refresh-0', 'refresh-1'])
  })

  it('does not contact the provider when another instance already rotated the token', async () => {
    const redis = useRedis()
    const cookie = await signIn()
    // Another instance holds the lock …
    redis.values.set(lockKey(), { value: 'other', expiresAt: Date.now() + 10_000 })
    const pending = call(cookie)
    await tick(150)
    // … and stores the rotated tokens.
    stored().refreshToken = await encryptToken('refresh-elsewhere', TOKEN_KEY)
    stored().exp = now() + 3600

    expect((await pending).status).toBe(200)
    expect(mocks.fetch).not.toHaveBeenCalled()
    // The lock of the other instance is left alone.
    expect(redis.values.get(lockKey())?.value).toBe('other')
  })

  it('signs out every waiting request when the refresh fails (unchanged failure behavior)', async () => {
    const redis = useRedis()
    const cookie = await signIn()
    let reject!: (error: Error) => void
    mocks.fetch.mockImplementation(() => new Promise((_, r) => (reject = r)))

    const first = call(cookie)
    const second = call(cookie)
    await tick(250)
    reject(new Error('invalid_grant'))
    const [a, b] = await Promise.all([first, second])

    expect([a.status, b.status]).toEqual([401, 401])
    expect(mocks.fetch).toHaveBeenCalledTimes(1)
    expect(mocks.storage.size).toBe(0)
    expect(redis.values.has(lockKey())).toBe(false)
  })

  it('signs out a request waiting in another instance when the holder failed and cleared the session', async () => {
    const redis = useRedis()
    const cookie = await signIn()
    // Another instance holds the lock …
    redis.values.set(lockKey(), { value: 'other', expiresAt: Date.now() + 10_000 })
    const pending = call(cookie)
    await tick(150)
    // … its refresh fails, so it clears the session before releasing the lock.
    mocks.storage.delete(sessionId())
    redis.values.delete(lockKey())

    expect((await pending).status).toBe(401)
    expect(mocks.fetch).not.toHaveBeenCalled()
  })

  it('takes over when the lock expires without the token being rotated', async () => {
    const redis = useRedis()
    const cookie = await signIn()
    // A holder that died before writing: the lock disappears with its TTL.
    redis.values.set(lockKey(), { value: 'dead', expiresAt: Date.now() + 200 })

    expect((await call(cookie)).status).toBe(200)
    expect(sentRefreshTokens()).toEqual(['refresh-0'])
  })

  it('answers 503 and keeps the session when the concurrent refresh does not finish in time', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'Date'] })
    const redis = useRedis()
    const cookie = await signIn()
    redis.values.set(lockKey(), { value: 'stuck', expiresAt: Date.now() + 60_000 })

    let settled = false
    const pending = call(cookie).finally(() => (settled = true))
    // Advance in small steps so the real async work between polls (crypto, h3) can run.
    for (let elapsed = 0; !settled && elapsed < 20_000; elapsed += 100) {
      await vi.advanceTimersByTimeAsync(100)
    }
    const res = await pending

    expect(res.status).toBe(503)
    expect(mocks.fetch).not.toHaveBeenCalled()
    expect(mocks.storage.size).toBe(1)
  })

  it('logs and ignores a failed lock release (the TTL removes the lock)', async () => {
    const redis = useRedis()
    redis.failEval = true
    const cookie = await signIn()

    expect((await call(cookie)).status).toBe(200)
    expect(mocks.logger.warn).toHaveBeenCalledWith(
      expect.stringContaining('Failed to release the token refresh lock'),
    )
  })
})

describe('refresh without the redis driver', () => {
  it.each([
    ['no mount driver', undefined],
    ['memory driver', { name: 'memory' }],
    ['redis-named driver without getInstance', { name: 'redis' }],
  ])('refreshes once per process without a lock (%s)', async (_, driver) => {
    mocks.driver = driver
    const cookie = await signIn()
    const open = gatedTokenEndpoint()

    const first = call(cookie)
    const second = call(cookie)
    await tick(50)
    open()
    const [a, b] = await Promise.all([first, second])

    expect([a.status, b.status]).toEqual([200, 200])
    // No storage lock, but the requests of this process share one refresh.
    expect(sentRefreshTokens()).toEqual(['refresh-0'])
    expect(await storedRefreshToken()).toBe('refresh-1')
  })
})

describe('refresh within one process', () => {
  it.each([
    ['redis driver', 'redis'],
    ['memory driver', 'memory'],
  ])('sends one refresh for five parallel requests (%s)', async (_, name) => {
    const redis = name === 'redis' ? useRedis() : undefined
    if (!redis) mocks.driver = { name }
    const cookie = await signIn()
    const open = gatedTokenEndpoint()

    const pending = [1, 2, 3, 4, 5].map(() => call(cookie))
    await tick(50)
    open()
    const results = await Promise.all(pending)

    expect(results.map(({ status }) => status)).toEqual([200, 200, 200, 200, 200])
    expect(sentRefreshTokens()).toEqual(['refresh-0'])
    const bodies = await Promise.all(results.map((res) => res.json()))
    expect(new Set(bodies.map((body) => body.expireAt))).toEqual(new Set([stored().exp]))
    if (redis) {
      // Only the leading request takes the lock; the others wait in memory, not on redis.
      expect(redis.sets).toBe(1)
      expect(redis.values.has(lockKey())).toBe(false)
    }
  })

  it('starts a new refresh after the shared one finished', async () => {
    const cookie = await signIn()
    expect((await call(cookie)).status).toBe(200)
    stored().exp = now() - 1

    expect((await call(cookie)).status).toBe(200)
    expect(sentRefreshTokens()).toEqual(['refresh-0', 'refresh-1'])
  })
})

describe('a failed refresh while another request stored newer tokens', () => {
  /** Token endpoint that fails after another instance stored rotated tokens. */
  function failAfterOtherInstanceRefreshed(error: Error) {
    mocks.fetch.mockImplementation(async () => {
      stored().refreshToken = await encryptToken('refresh-elsewhere', TOKEN_KEY)
      stored().accessToken = await encryptToken('access-elsewhere', TOKEN_KEY)
      stored().exp = now() + 3600
      throw error
    })
  }

  it('keeps the session and adopts the stored tokens', async () => {
    const redis = useRedis()
    const cookie = await signIn()
    failAfterOtherInstanceRefreshed(new Error('invalid_grant'))

    const res = await call(cookie)

    expect(res.status).toBe(200)
    expect((await res.json()).expireAt).toBe(stored().exp)
    expect(mocks.storage.size).toBe(1)
    expect(await storedRefreshToken()).toBe('refresh-elsewhere')
    expect(redis.values.has(lockKey())).toBe(false)
    expect(mocks.logger.warn).toHaveBeenCalledWith(
      '[member-view] Using the tokens another request stored after the failed refresh',
    )
    // The next request uses the adopted tokens without a refresh.
    expect((await call(cookie)).status).toBe(200)
    expect(mocks.fetch).toHaveBeenCalledTimes(1)
  })

  it('keeps every request of the process signed in', async () => {
    useRedis()
    const cookie = await signIn()
    failAfterOtherInstanceRefreshed(new Error('invalid_grant'))

    const results = await Promise.all([1, 2, 3].map(() => call(cookie)))

    expect(results.map(({ status }) => status)).toEqual([200, 200, 200])
    expect(mocks.fetch).toHaveBeenCalledTimes(1)
    expect(mocks.storage.size).toBe(1)
  })

  it('still signs out when nothing newer is stored', async () => {
    useRedis()
    const cookie = await signIn()
    mocks.fetch.mockRejectedValue(new Error('invalid_grant'))

    const res = await call(cookie)

    expect(res.status).toBe(401)
    expect(mocks.storage.size).toBe(0)
  })
})

describe('the token request timeout', () => {
  /** What ofetch throws when the request signal times out. */
  const timeoutError = () =>
    Object.assign(new Error(`[POST] "${TOKEN_URL}": <no response>`), {
      name: 'FetchError',
      cause: Object.assign(new Error('The operation was aborted due to timeout'), {
        name: 'TimeoutError',
      }),
    })

  it('is shorter than the lock TTL and bounds the request', async () => {
    expect(REFRESH_REQUEST_TIMEOUT_MS).toBe(8_000)
    expect(REFRESH_REQUEST_TIMEOUT_MS).toBeLessThan(REFRESH_LOCK_TTL_MS)
    useRedis()
    const cookie = await signIn()

    expect((await call(cookie)).status).toBe(200)

    const { signal } = mocks.fetch.mock.calls[0]![1]
    expect(signal).toBeInstanceOf(AbortSignal)
    expect(signal.aborted).toBe(false)
  })

  it('adopts the tokens another request stored after the timeout', async () => {
    const redis = useRedis()
    const cookie = await signIn()
    mocks.fetch.mockImplementation(async () => {
      stored().refreshToken = await encryptToken('refresh-elsewhere', TOKEN_KEY)
      stored().exp = now() + 3600
      throw timeoutError()
    })

    const res = await call(cookie)

    expect(res.status).toBe(200)
    expect(mocks.storage.size).toBe(1)
    expect(redis.values.has(lockKey())).toBe(false)
  })

  it('signs out and releases the lock when nothing newer is stored', async () => {
    const redis = useRedis()
    const cookie = await signIn()
    mocks.fetch.mockRejectedValue(timeoutError())

    const res = await call(cookie)

    expect(res.status).toBe(401)
    // The possibly redeemed refresh token is not kept for a later refresh.
    expect(mocks.storage.size).toBe(0)
    expect(redis.values.has(lockKey())).toBe(false)
    expect(mocks.logger.error).toHaveBeenCalledWith(
      expect.stringContaining('Token request timed out after 8000 ms'),
    )
  })
})

describe('storing the refreshed tokens', () => {
  it('retries a failed write and logs it', async () => {
    useRedis()
    const cookie = await signIn()
    mocks.setItemFailures = 2

    expect((await call(cookie)).status).toBe(200)
    expect(await storedRefreshToken()).toBe('refresh-1')
    expect(mocks.logger.warn).toHaveBeenCalledTimes(2)
    expect(mocks.logger.warn).toHaveBeenCalledWith(
      expect.stringContaining('Failed to store refreshed tokens (attempt 1/3), retrying'),
    )
    expect(mocks.logger.info).toHaveBeenCalledWith(
      '[member-view] Stored refreshed tokens on attempt 3/3',
    )
  })

  it('signs out when the refreshed tokens cannot be stored', async () => {
    const redis = useRedis()
    const cookie = await signIn()
    mocks.setItemFailures = 3

    const res = await call(cookie)
    expect(res.status).toBe(401)
    expect(clearsCookie(res)).toBe(true)
    expect(mocks.fetch).toHaveBeenCalledTimes(1)
    expect(mocks.logger.error).toHaveBeenCalledWith(
      expect.stringContaining('Failed to store refreshed tokens after 3 attempts'),
    )
    // The redeemed refresh token is not left behind for a later refresh.
    expect(mocks.storage.size).toBe(0)
    // The lock is released so the next request does not wait for the TTL.
    expect(redis.values.has(lockKey())).toBe(false)
  })

  it('still deletes the cookie when the storage cannot clear the session either', async () => {
    const redis = useRedis()
    const cookie = await signIn()
    mocks.setItemFailures = 3
    mocks.removeItemFailures = 1

    const res = await call(cookie)
    expect(res.status).toBe(401)
    expect(clearsCookie(res)).toBe(true)
    expect(mocks.logger.error).toHaveBeenCalledWith(
      expect.stringContaining('Failed to clear the session, deleting the session cookie only'),
    )
    expect(redis.values.has(lockKey())).toBe(false)
  })

  it('signs out every request of the process when the tokens cannot be stored', async () => {
    useRedis()
    const cookie = await signIn()
    mocks.setItemFailures = 3

    const results = await Promise.all([1, 2, 3].map(() => call(cookie)))

    expect(results.map(({ status }) => status)).toEqual([401, 401, 401])
    expect(mocks.fetch).toHaveBeenCalledTimes(1)
  })
})

describe('GET /api/_auth/session while another request refreshes', () => {
  it('answers with the cookie session after 3 s instead of signing out', async () => {
    const redis = useRedis()
    const cookie = await signIn()
    redis.values.set(lockKey(), { value: 'stuck', expiresAt: Date.now() + 60_000 })

    const { res, elapsed } = await settleWithFakeTimers(() => fetchSession(cookie))

    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body).toMatchObject({ provider: 'member-view', canRefresh: true })
    // The cookie session as it is: expireAt not updated, no tokens.
    expect(body.expireAt).toBeLessThan(now())
    expect(body).not.toHaveProperty('accessToken')
    expect(body).not.toHaveProperty('idToken')
    expect(elapsed).toBeGreaterThanOrEqual(3_000)
    expect(elapsed).toBeLessThan(12_000)
    expect(mocks.fetch).not.toHaveBeenCalled()
    expect(mocks.storage.size).toBe(1)
    expect(clearsCookie(res)).toBe(false)
  })

  it('keeps the 503 after 12 s for other callers (proxy, requireUserSession)', async () => {
    const redis = useRedis()
    const cookie = await signIn()
    redis.values.set(lockKey(), { value: 'stuck', expiresAt: Date.now() + 60_000 })

    const { res, elapsed } = await settleWithFakeTimers(() => call(cookie))

    expect(res.status).toBe(503)
    expect(elapsed).toBeGreaterThanOrEqual(12_000)
  })

  it('stops waiting after 3 s while the shared refresh goes on for the others', async () => {
    const redis = useRedis()
    const cookie = await signIn()
    redis.values.set(lockKey(), { value: 'other', expiresAt: Date.now() + 60_000 })
    vi.useFakeTimers({ toFake: ['setTimeout', 'Date'] })

    // A proxy request starts the shared refresh and waits for the other instance …
    let proxySettled = false
    const proxy = call(cookie).finally(() => (proxySettled = true))
    await vi.advanceTimersByTimeAsync(200)
    // … the session endpoint joins it and gives up after 3 s.
    let fetchSettled = false
    const sessionFetch = fetchSession(cookie).finally(() => (fetchSettled = true))
    for (let elapsed = 0; !fetchSettled && elapsed < 6_000; elapsed += 100) {
      await vi.advanceTimersByTimeAsync(100)
    }
    expect((await sessionFetch).status).toBe(200)
    expect(proxySettled).toBe(false)

    // The other instance finishes: the proxy request adopts its tokens.
    stored().refreshToken = await encryptToken('refresh-elsewhere', TOKEN_KEY)
    stored().exp = now() + 3600
    redis.values.delete(lockKey())
    for (let elapsed = 0; !proxySettled && elapsed < 2_000; elapsed += 100) {
      await vi.advanceTimersByTimeAsync(100)
    }
    expect((await proxy).status).toBe(200)
    expect(mocks.fetch).not.toHaveBeenCalled()
  })

  it('signs out the joined requests cleanly when the refresh fails after the endpoint answered', async () => {
    const redis = useRedis()
    const cookie = await signIn()
    redis.values.set(lockKey(), { value: 'other', expiresAt: Date.now() + 60_000 })
    mocks.fetch.mockRejectedValue(new Error('invalid_grant'))
    vi.useFakeTimers({ toFake: ['setTimeout', 'Date'] })

    // The session endpoint starts the shared refresh and answers after 3 s …
    let fetchSettled = false
    const sessionFetch = fetchSession(cookie).finally(() => (fetchSettled = true))
    await vi.advanceTimersByTimeAsync(200)
    let proxySettled = false
    const proxy = call(cookie).finally(() => (proxySettled = true))
    for (let elapsed = 0; !fetchSettled && elapsed < 6_000; elapsed += 100) {
      await vi.advanceTimersByTimeAsync(100)
    }
    expect((await sessionFetch).status).toBe(200)

    // … then the other instance's lock goes away unrotated and the refresh fails.
    redis.values.delete(lockKey())
    for (let elapsed = 0; !proxySettled && elapsed < 3_000; elapsed += 100) {
      await vi.advanceTimersByTimeAsync(100)
    }
    const res = await proxy
    expect(res.status).toBe(401)
    expect(clearsCookie(res)).toBe(true)
    expect(mocks.fetch).toHaveBeenCalledTimes(1)
    expect(mocks.storage.size).toBe(0)
  })

  it('answers with the refreshed session when the refresh finishes in time', async () => {
    useRedis()
    const cookie = await signIn()

    const res = await fetchSession(cookie)

    expect(res.status).toBe(200)
    expect((await res.json()).expireAt).toBe(stored().exp)
    expect(sentRefreshTokens()).toEqual(['refresh-0'])
  })

  it('still answers {} when the refresh fails', async () => {
    useRedis()
    const cookie = await signIn()
    mocks.fetch.mockRejectedValue(new Error('invalid_grant'))

    const res = await fetchSession(cookie)

    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({})
    expect(mocks.storage.size).toBe(0)
  })
})

describe('coordinateRefresh', () => {
  const timing = { ttlMs: 1_000, waitMs: 120, pollMs: 20 }
  const seen = async () => ({
    exp: 0,
    iat: 0,
    createdAt: new Date(),
    updatedAt: new Date(),
    accessToken: await encryptToken('a', TOKEN_KEY),
    refreshToken: await encryptToken('r', TOKEN_KEY),
  })

  it('returns unlocked when the oidc mount is not redis', async () => {
    mocks.driver = { name: 'memory' }
    expect(await coordinateRefresh('sid', await seen(), vi.fn(), timing)).toEqual({
      kind: 'unlocked',
    })
  })

  it('throws RefreshLockTimeoutError after the wait time', async () => {
    const redis = useRedis()
    const session = await seen()
    mocks.storage.set('sid', session)
    redis.values.set(`${REDIS_BASE}:refresh-lock:sid`, {
      value: 'x',
      expiresAt: Date.now() + 5_000,
    })

    await expect(coordinateRefresh('sid', session, vi.fn(), timing)).rejects.toBeInstanceOf(
      RefreshLockTimeoutError,
    )
  })

  it('keeps the lock key without a prefix when the driver has no base', async () => {
    const redis = new FakeRedis()
    mocks.driver = { name: 'redis', options: {}, getInstance: () => redis }
    const session = await seen()
    mocks.storage.set('sid', session)

    const result = await coordinateRefresh('sid', session, vi.fn(), timing)
    expect(result.kind).toBe('locked')
    expect(redis.values.has('refresh-lock:sid')).toBe(true)
    if (result.kind === 'locked') await result.release()
    expect(redis.values.size).toBe(0)
  })
})

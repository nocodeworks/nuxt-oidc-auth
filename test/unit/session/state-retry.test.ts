/**
 * State verification failure recovery (nocodeworks patch)
 *
 * Runs the real login and callback handlers on h3 with stubbed provider endpoints.
 * Covers:
 * - providers.<provider>.sessionConfiguration.maxAuthSessionAge reaches the auth session (login + callback)
 * - a failed state check starts exactly one new authorization request with a fresh state
 * - a second failure stops at stateErrorRedirectUrl with an error code
 * - the failed response's code is never redeemed
 */

import { createApp, eventHandler, toWebHandler } from 'h3'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const TOKEN_URL = 'https://op.example.com/connect/token'
const AUTHORIZE_URL = 'https://op.example.com/connect/authorize'

const mocks = vi.hoisted(() => ({
  storage: new Map<string, any>(),
  fetch: vi.fn<(url: string, options: any) => Promise<any>>(),
  config: {} as Record<string, any>,
}))

vi.mock('#imports', () => ({ useRuntimeConfig: () => mocks.config }))
vi.mock('nitropack/runtime', () => ({
  useStorage: () => ({
    getItem: async (key: string) => mocks.storage.get(key) ?? null,
    setItem: async (key: string, value: unknown) => void mocks.storage.set(key, value),
    removeItem: async (key: string) => void mocks.storage.delete(key),
  }),
}))
vi.mock('ofetch', () => ({ ofetch: mocks.fetch }))

process.env.NUXT_OIDC_SESSION_SECRET = 'session-secret-session-secret-session-secret'
process.env.NUXT_OIDC_AUTH_SESSION_SECRET = 'auth-session-secret-auth-session-secret'
process.env.NUXT_OIDC_TOKEN_KEY = btoa('0123456789abcdef0123456789abcdef')

const { getUserSession } = await import('../../../src/runtime/server/utils/session')
const { default: loginHandler } = await import('../../../src/runtime/server/handler/login.get')
const { default: callbackHandler } = await import('../../../src/runtime/server/handler/callback')
const { buildStateErrorRedirectUrl } = await import('../../../src/runtime/server/utils/state-retry')

const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const accessToken = () => {
  const now = Math.trunc(Date.now() / 1000)
  return `${encode({ alg: 'RS256', typ: 'JWT' })}.${encode({ exp: now + 3600, iat: now })}.c2ln`
}

const app = createApp()
app.use(
  '/session',
  eventHandler((event) => getUserSession(event)),
)
app.use(
  eventHandler((event) => {
    if (event.path.split('?')[0]!.endsWith('/login')) return loginHandler(event)
    return callbackHandler(event)
  }),
)
const handle = toWebHandler(app)

const setCookiesOf = (res: Response, name: string) =>
  res.headers.getSetCookie().filter((cookie) => cookie.startsWith(`${name}=`))
const cookieOf = (res: Response, name: string) => setCookiesOf(res, name).at(-1)!.split(';')[0]!

const expiresOf = (res: Response) =>
  Date.parse(/Expires=([^;]+)/.exec(setCookiesOf(res, 'oidc').at(-1)!)![1]!)

const get = (path: string, cookie = '') =>
  handle(new Request(`http://localhost${path}`, { headers: { cookie } }))

async function login(provider: string, query = '') {
  const res = await get(`/auth/${provider}/login${query}`)
  expect(res.status).toBe(302)
  const location = new URL(res.headers.get('location')!)
  expect(`${location.origin}${location.pathname}`).toBe(AUTHORIZE_URL)
  return { res, state: location.searchParams.get('state')!, oidcCookie: cookieOf(res, 'oidc') }
}

const tokenCalls = () => mocks.fetch.mock.calls.filter(([url]) => url === TOKEN_URL)

function setProviderConfig(
  sessionConfiguration?: Record<string, unknown>,
  extra: Record<string, unknown> = {},
) {
  mocks.config.oidc = {
    session: { missingPersistentSession: 'warn', maxAge: 3600 },
    providers: {
      'tabi-guide': {
        clientId: 'client',
        clientSecret: 'unused',
        baseUrl: 'https://op.example.com',
        redirectUri: 'https://app/auth/tabi-guide/callback',
        authenticationScheme: 'none',
        authorizationUrl: AUTHORIZE_URL,
        tokenUrl: TOKEN_URL,
        userInfoUrl: '',
        ...(sessionConfiguration && { sessionConfiguration }),
        ...extra,
      },
    },
  }
}

describe('state verification failure recovery', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2026-12-03T00:00:00Z'))
    mocks.storage.clear()
    mocks.fetch.mockReset().mockImplementation(async () => ({
      access_token: accessToken(),
      refresh_token: 'refresh',
      expires_in: '3600',
      token_type: 'Bearer',
    }))
    setProviderConfig()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  describe('maxAuthSessionAge (provider sessionConfiguration)', () => {
    it('defaults the auth session cookie to 300 seconds', async () => {
      const { res } = await login('tabi-guide')
      // h3 sets the auth session lifetime as Expires (and as the seal TTL, checked on unseal)
      expect(expiresOf(res)).toBe(Date.now() + 300 * 1000)
    })

    it('applies the provider value on login', async () => {
      setProviderConfig({ maxAuthSessionAge: 900 })
      const { res } = await login('tabi-guide')
      expect(expiresOf(res)).toBe(Date.now() + 900 * 1000)
    })

    it('accepts a callback 10 minutes after login when set to 15 minutes', async () => {
      setProviderConfig({ maxAuthSessionAge: 900 })
      const { state, oidcCookie } = await login('tabi-guide')
      vi.advanceTimersByTime(10 * 60 * 1000)
      const res = await get(`/auth/tabi-guide/callback?code=code&state=${state}`, oidcCookie)
      expect(res.status).toBe(302)
      expect(res.headers.get('location')).toBe('/')
      expect(tokenCalls()).toHaveLength(1)
      const session = await (await get('/session', cookieOf(res, 'nuxt-oidc-auth'))).json()
      expect(session.provider).toBe('tabi-guide')
    })

    it('rejects the same callback with the 300 second default', async () => {
      const { state, oidcCookie } = await login('tabi-guide')
      vi.advanceTimersByTime(10 * 60 * 1000)
      const res = await get(`/auth/tabi-guide/callback?code=code&state=${state}`, oidcCookie)
      expect(res.headers.get('location')).toBe('/auth/tabi-guide/login?stateRetry=1')
      expect(tokenCalls()).toHaveLength(0)
    })

    it('rejects a callback after the configured 15 minutes', async () => {
      setProviderConfig({ maxAuthSessionAge: 900 })
      const { state, oidcCookie } = await login('tabi-guide')
      vi.advanceTimersByTime(16 * 60 * 1000)
      const res = await get(`/auth/tabi-guide/callback?code=code&state=${state}`, oidcCookie)
      expect(res.headers.get('location')).toBe('/auth/tabi-guide/login?stateRetry=1')
      expect(tokenCalls()).toHaveLength(0)
    })
  })

  describe('first failure', () => {
    it('starts a new authorization request when the auth session cookie is missing', async () => {
      const { state } = await login('tabi-guide')
      const res = await get(`/auth/tabi-guide/callback?code=code&state=${state}`)
      expect(res.status).toBe(302)
      expect(res.headers.get('location')).toBe('/auth/tabi-guide/login?stateRetry=1')
      // the failed response is discarded: its code is never redeemed
      expect(tokenCalls()).toHaveLength(0)
      // the stale auth session cookie is removed
      expect(setCookiesOf(res, 'oidc').at(-1)).toMatch(/Max-Age=0/)
    })

    it('keeps callbackRedirectUrl when the auth session exists but state does not match', async () => {
      const { oidcCookie } = await login('tabi-guide', '?callbackRedirectUrl=/private/onboarding')
      const res = await get('/auth/tabi-guide/callback?code=code&state=forged', oidcCookie)
      expect(res.headers.get('location')).toBe(
        '/auth/tabi-guide/login?stateRetry=1&callbackRedirectUrl=%2Fprivate%2Fonboarding',
      )
      expect(tokenCalls()).toHaveLength(0)
    })

    it.each(['/\\evil.com', '//evil.com', '/%5Cevil.com', '/\t/evil.com', 'https://evil.com'])(
      'drops an unsafe callbackRedirectUrl (%j) on login and lands on the configured one',
      async (unsafe) => {
        const { state, oidcCookie } = await login(
          'tabi-guide',
          `?callbackRedirectUrl=${encodeURIComponent(unsafe)}`,
        )
        const res = await get(`/auth/tabi-guide/callback?code=code&state=${state}`, oidcCookie)
        expect(res.headers.get('location')).toBe('/')
        expect(tokenCalls()).toHaveLength(1)
      },
    )

    it('does not retry an error response from the authorization server', async () => {
      const { state, oidcCookie } = await login('tabi-guide')
      const res = await get(
        `/auth/tabi-guide/callback?error=access_denied&state=${state}`,
        oidcCookie,
      )
      expect(res.headers.get('location')).toBe('/')
      expect(tokenCalls()).toHaveLength(0)
    })
  })

  describe('retry', () => {
    it('uses a fresh state and PKCE verifier, never the failed request values', async () => {
      const first = await login('tabi-guide')
      const firstChallenge = new URL(
        (await get('/auth/tabi-guide/login')).headers.get('location')!,
      ).searchParams.get('code_challenge')
      const retry = await login('tabi-guide', '?stateRetry=1')
      expect(retry.state).not.toBe(first.state)
      expect(retry.state.endsWith('.retry')).toBe(true)
      const retryChallenge = new URL(retry.res.headers.get('location')!).searchParams.get(
        'code_challenge',
      )
      expect(retryChallenge).not.toBe(firstChallenge)
    })

    it('signs in when the retried request comes back in time', async () => {
      const { state: staleState } = await login(
        'tabi-guide',
        '?callbackRedirectUrl=/private/onboarding',
      )
      // first callback arrives without the (expired) auth session cookie
      const failed = await get(`/auth/tabi-guide/callback?code=stale-code&state=${staleState}`)
      const retryPath = failed.headers.get('location')!
      expect(retryPath).toBe('/auth/tabi-guide/login?stateRetry=1')

      const retry = await get(retryPath)
      const retryState = new URL(retry.headers.get('location')!).searchParams.get('state')!
      const res = await get(
        `/auth/tabi-guide/callback?code=fresh-code&state=${retryState}`,
        cookieOf(retry, 'oidc'),
      )
      expect(res.headers.get('location')).toBe('/')
      expect(tokenCalls()).toHaveLength(1)
      expect(String(tokenCalls()[0]![1].body)).toContain('code=fresh-code')
      expect(String(tokenCalls()[0]![1].body)).not.toContain('stale-code')
      const session = await (await get('/session', cookieOf(res, 'nuxt-oidc-auth'))).json()
      expect(session.provider).toBe('tabi-guide')
    })

    it('stops at "/" with an error code when the retry fails as well (default)', async () => {
      const retry = await login('tabi-guide', '?stateRetry=1')
      const res = await get(`/auth/tabi-guide/callback?code=code&state=${retry.state}`)
      expect(res.headers.get('location')).toBe('/?oidcError=state_verification_failed')
      expect(tokenCalls()).toHaveLength(0)
    })

    it('stops at stateErrorRedirectUrl when configured', async () => {
      setProviderConfig(undefined, { stateErrorRedirectUrl: '/signin?reason=x' })
      const retry = await login('tabi-guide', '?stateRetry=1')
      const res = await get(`/auth/tabi-guide/callback?code=code&state=${retry.state}`)
      expect(res.headers.get('location')).toBe(
        '/signin?reason=x&oidcError=state_verification_failed',
      )
    })

    it('stops instead of looping when no cookie survives at all', async () => {
      // cookies blocked: every callback arrives without the auth session cookie
      const first = await login('tabi-guide')
      const failed = await get(`/auth/tabi-guide/callback?code=code&state=${first.state}`)
      const retry = await get(failed.headers.get('location')!)
      const retryState = new URL(retry.headers.get('location')!).searchParams.get('state')!
      const res = await get(`/auth/tabi-guide/callback?code=code&state=${retryState}`)
      expect(res.headers.get('location')).toBe('/?oidcError=state_verification_failed')
      expect(tokenCalls()).toHaveLength(0)
    })
  })

  describe('buildStateErrorRedirectUrl', () => {
    it('rejects non-local paths', () => {
      expect(() => buildStateErrorRedirectUrl('https://evil.example.com')).toThrow()
      expect(() => buildStateErrorRedirectUrl('//evil.example.com')).toThrow()
      expect(() => buildStateErrorRedirectUrl('')).toThrow()
    })

    it.each(['/\\evil.com', '\\\\evil.com', '/%5Cevil.com', '/\t/evil.com', 'javascript:alert(1)'])(
      'rejects %j (same check as callbackRedirectUrl)',
      (value) => {
        expect(() => buildStateErrorRedirectUrl(value)).toThrow()
      },
    )

    it('appends the error code to a local path', () => {
      expect(buildStateErrorRedirectUrl('/ok/path?x=1')).toBe(
        '/ok/path?x=1&oidcError=state_verification_failed',
      )
    })
  })
})

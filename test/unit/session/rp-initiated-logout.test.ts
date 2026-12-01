/**
 * RP-Initiated Logout Tests
 *
 * Runs the real logout handler and session utils on h3 with an in-memory storage.
 */

import { createApp, eventHandler, toWebHandler } from 'h3'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const TOKEN_KEY = btoa('0123456789abcdef0123456789abcdef')
const CLIENT_ID = 'test-client'
const LOGOUT_REDIRECT = 'https://app.example.com/'
const ID_TOKEN = 'header.payload.signature'

const mocks = vi.hoisted(() => ({
  storage: new Map<string, unknown>(),
  fetch: vi.fn<() => void>(),
  config: {} as Record<string, any>,
}))

vi.mock('#imports', () => ({ useRuntimeConfig: () => mocks.config }))
vi.mock('nitropack/runtime', () => ({
  useStorage: () => ({
    getItem: async (key: string) => mocks.storage.get(key) ?? null,
    removeItem: async (key: string) => void mocks.storage.delete(key),
  }),
}))
vi.mock('ofetch', () => ({ ofetch: mocks.fetch }))

process.env.NUXT_OIDC_SESSION_SECRET = 'session-secret-session-secret-session-secret'
process.env.NUXT_OIDC_TOKEN_KEY = TOKEN_KEY

const { default: logoutHandler } = await import('../../../src/runtime/server/handler/logout.get')
const { getUserSessionId, setUserSession } =
  await import('../../../src/runtime/server/utils/session')
const { encryptToken } = await import('../../../src/runtime/server/utils/security')

mocks.config.oidc = {
  session: { missingPersistentSession: 'warn', maxAge: 3600 },
  providers: Object.fromEntries(
    ['tabi-guide', 'member-view', 'lifefinder', 'keycloak'].map((key) => [
      key,
      {
        clientId: CLIENT_ID,
        logoutUrl: 'https://op.example.com/connect/endsession',
        logoutRedirectUri: LOGOUT_REDIRECT,
      },
    ]),
  ),
}

interface SignInState {
  provider: string
  expired?: boolean
}

let signInState: SignInState

const app = createApp()
app.use(
  '/signin',
  eventHandler(async (event) => {
    const { provider, expired } = signInState
    const exp = Math.trunc(Date.now() / 1000) + (expired ? -3600 : 3600)
    await setUserSession(event, { provider, canRefresh: true, expireAt: exp } as any)
    mocks.storage.set(await getUserSessionId(event), {
      exp,
      accessToken: await encryptToken('access', TOKEN_KEY),
      refreshToken: await encryptToken('refresh', TOKEN_KEY),
      idToken: await encryptToken(ID_TOKEN, TOKEN_KEY),
    })
    return 'ok'
  }),
)
app.use(logoutHandler)
const handle = toWebHandler(app)

async function signIn(state: SignInState) {
  signInState = state
  const res = await handle(new Request('http://localhost/signin'))
  expect(await res.text()).toBe('ok')
  return res.headers.getSetCookie().at(-1)!.split(';')[0]!
}

async function logout(provider: string, cookie?: string) {
  const res = await handle(
    new Request(`http://localhost/auth/${provider}/logout`, { headers: cookie ? { cookie } : {} }),
  )
  expect(res.status).toBe(302)
  const url = new URL(res.headers.get('location')!)
  return {
    endpoint: url.origin + url.pathname,
    params: Object.fromEntries(url.searchParams),
    cookies: res.headers.getSetCookie(),
  }
}

describe('rp-initiated logout', () => {
  const expected = { post_logout_redirect_uri: LOGOUT_REDIRECT, client_id: CLIENT_ID }

  beforeEach(() => {
    mocks.storage.clear()
    mocks.fetch.mockReset()
  })

  it.each(['tabi-guide', 'member-view', 'lifefinder'])(
    'sends client_id without id_token_hint and clears the session (%s)',
    async (provider) => {
      const { endpoint, params, cookies } = await logout(provider, await signIn({ provider }))

      expect(endpoint).toBe('https://op.example.com/connect/endsession')
      expect(params).toEqual(expected)
      expect(mocks.storage.size).toBe(0)
      expect(cookies.some((cookie) => cookie.startsWith('nuxt-oidc-auth=;'))).toBe(true)
    },
  )

  it('does not refresh an expired session', async () => {
    const cookie = await signIn({ provider: 'tabi-guide', expired: true })

    expect((await logout('tabi-guide', cookie)).params).toEqual(expected)
    expect(mocks.fetch).not.toHaveBeenCalled()
  })

  it('still reaches the provider when there is no session', async () => {
    expect((await logout('tabi-guide')).params).toEqual(expected)
  })

  it('does not add client_id for providers that do not opt in', async () => {
    const cookie = await signIn({ provider: 'keycloak' })

    expect((await logout('keycloak', cookie)).params).not.toHaveProperty('client_id')
  })
})

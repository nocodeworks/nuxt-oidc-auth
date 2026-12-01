/**
 * DPoP UserInfo Tests
 *
 * Runs the real callback handler on h3 with an in-memory storage and stubbed provider endpoints.
 */

import { createApp, eventHandler, toWebHandler } from 'h3'
import { calculateJwkThumbprint, decodeProtectedHeader, importJWK, jwtVerify } from 'jose'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const TOKEN_URL = 'https://op.example.com/connect/token'
const USERINFO_URL = 'https://op.example.com/connect/userinfo'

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

const { getUserSession, useAuthSession } = await import('../../../src/runtime/server/utils/session')
const { default: callbackHandler } = await import('../../../src/runtime/server/handler/callback')
const { computeAth } = await import('../../../src/runtime/server/utils/dpop')

const now = Math.trunc(Date.now() / 1000)
const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const ACCESS_TOKEN = `${encode({ alg: 'RS256', typ: 'JWT' })}.${encode({ exp: now + 3600, iat: now })}.c2ln`

let tokenType: string | undefined

const app = createApp()
app.use(
  '/prepare',
  eventHandler(async (event) => {
    const session = await useAuthSession(event)
    await session.update({ state: 'state', codeVerifier: 'verifier', redirect: 'https://app/' })
    return 'ok'
  }),
)
app.use(
  '/session',
  eventHandler((event) => getUserSession(event)),
)
app.use(callbackHandler)
const handle = toWebHandler(app)

const cookieOf = (res: Response, name: string) =>
  res.headers
    .getSetCookie()
    .filter((cookie) => cookie.startsWith(`${name}=`))
    .at(-1)!
    .split(';')[0]!

const get = (path: string, cookie = '') =>
  handle(new Request(`http://localhost${path}`, { headers: { cookie } }))

async function signIn(provider: string) {
  const oidcCookie = cookieOf(await get('/prepare'), 'oidc')
  const res = await get(`/auth/${provider}/callback?code=code&state=state`, oidcCookie)
  expect(res.status).toBe(302)
  const session = await (await get('/session', cookieOf(res, 'nuxt-oidc-auth'))).json()
  const [, userInfoOptions] = mocks.fetch.mock.calls.find(([url]) => url === USERINFO_URL)!
  return { session, headers: userInfoOptions.headers as Record<string, string> }
}

describe('dpop userinfo', () => {
  beforeEach(() => {
    mocks.storage.clear()
    mocks.fetch.mockReset().mockImplementation(async (url) =>
      url === USERINFO_URL
        ? { sub: 'user' }
        : {
            access_token: ACCESS_TOKEN,
            refresh_token: 'refresh',
            expires_in: '3600',
            ...(tokenType !== undefined && { token_type: tokenType }),
          },
    )
    mocks.config.oidc = {
      session: { missingPersistentSession: 'warn', maxAge: 3600 },
      providers: Object.fromEntries(
        ['tabi-guide', 'member-view', 'lifefinder'].map((key) => [
          key,
          {
            clientId: 'client',
            clientSecret: 'unused',
            baseUrl: 'https://op.example.com',
            redirectUri: 'https://app/',
            authenticationScheme: 'none',
            authorizationUrl: 'https://op.example.com/connect/authorize',
            tokenUrl: TOKEN_URL,
            userInfoUrl: USERINFO_URL,
            dpopEnabled: key !== 'lifefinder',
          },
        ]),
      ),
    }
  })

  it.each(
    ['tabi-guide', 'member-view'].flatMap((provider) =>
      ['Bearer', 'bearer', 'DPoP', undefined].map((type) => [provider, type] as const),
    ),
  )('sends the DPoP scheme with a proof (%s, token_type %s)', async (provider, type) => {
    tokenType = type

    const { session, headers } = await signIn(provider)

    expect(Object.keys(headers)).toEqual(['Authorization', 'DPoP'])
    expect(headers.Authorization).toBe(`DPoP ${ACCESS_TOKEN}`)
    const { jwk } = decodeProtectedHeader(headers.DPoP!)
    const { payload } = await jwtVerify(headers.DPoP!, await importJWK(jwk!, 'ES256'))
    expect(payload).toMatchObject({
      htm: 'GET',
      htu: USERINFO_URL,
      ath: await computeAth(ACCESS_TOKEN),
    })
    expect(await calculateJwkThumbprint(jwk!)).toBe([...mocks.storage.values()][0].dpopJkt)
    expect(session.userInfo).toEqual({ sub: 'user' })
  })

  it.each(['Bearer', 'bearer'])(
    'uses token_type for a sign-in without a keypair (%s)',
    async (type) => {
      tokenType = type

      const { session, headers } = await signIn('lifefinder')

      expect(headers).toEqual({ Authorization: `${type} ${ACCESS_TOKEN}` })
      expect(session.userInfo).toEqual({ sub: 'user' })
    },
  )
})

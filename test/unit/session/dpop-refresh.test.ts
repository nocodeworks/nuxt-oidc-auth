/**
 * DPoP Refresh Tests
 *
 * Runs the real session utils, refresh request and DPoP proof generation on h3 with an in-memory
 * storage and a stubbed token endpoint.
 */

import { createApp, eventHandler, toWebHandler } from 'h3'
import { calculateJwkThumbprint, decodeProtectedHeader, importJWK, jwtVerify } from 'jose'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const TOKEN_KEY = btoa('0123456789abcdef0123456789abcdef')
const TOKEN_URL = 'https://op.example.com/connect/token'
const PROVIDERS = ['tabi-guide', 'member-view', 'lifefinder']

const mocks = vi.hoisted(() => ({
  storage: new Map<string, any>(),
  fetch: vi.fn<(url: string, options: any) => Promise<any>>(),
  config: {} as Record<string, any>,
}))

vi.mock('#imports', () => ({ useRuntimeConfig: () => mocks.config }))
vi.mock('nitropack/runtime', () => ({
  useStorage: () => ({
    // A new JSON copy on every read, as the redis driver returns.
    getItem: async (key: string) =>
      mocks.storage.has(key) ? JSON.parse(JSON.stringify(mocks.storage.get(key))) : null,
    setItem: async (key: string, value: unknown) =>
      void mocks.storage.set(key, JSON.parse(JSON.stringify(value))),
    removeItem: async (key: string) => void mocks.storage.delete(key),
  }),
}))
vi.mock('ofetch', () => ({ ofetch: mocks.fetch }))

process.env.NUXT_OIDC_SESSION_SECRET = 'session-secret-session-secret-session-secret'
process.env.NUXT_OIDC_AUTH_SESSION_SECRET = 'auth-session-secret-auth-session-secret'
process.env.NUXT_OIDC_TOKEN_KEY = TOKEN_KEY

const { getUserSession, getUserSessionId, refreshUserSession, setUserSession, useAuthSession } =
  await import('../../../src/runtime/server/utils/session')
const { default: callbackHandler } = await import('../../../src/runtime/server/handler/callback')
const { default: refreshHandler } = await import('../../../src/runtime/server/api/refresh.post')
const { decryptToken, encryptToken } = await import('../../../src/runtime/server/utils/security')
const { generateDPoPKeypair } = await import('../../../src/runtime/server/utils/dpop')

const now = () => Math.trunc(Date.now() / 1000)

function jwt(payload: Record<string, unknown>) {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${encode({ alg: 'RS256', typ: 'JWT' })}.${encode(payload)}.c2ln`
}

let issued = 0
async function issueTokens() {
  issued++
  return {
    access_token: jwt({ exp: now() + 3600, iat: now(), jti: String(issued) }),
    refresh_token: `refresh-${issued}`,
    expires_in: '3600',
    token_type: 'Bearer',
  }
}

type Stored = Record<string, unknown>
let seed: { provider: string; extra: Stored }

const app = createApp()
app.use(
  '/signin',
  eventHandler(async (event) => {
    const { provider, extra } = seed
    const exp = now() - 60
    await setUserSession(event, { provider, canRefresh: true, expireAt: exp } as any)
    mocks.storage.set(await getUserSessionId(event), {
      createdAt: new Date(),
      updatedAt: new Date(),
      exp,
      iat: exp - 3600,
      accessToken: await encryptToken('access', TOKEN_KEY),
      refreshToken: await encryptToken('refresh-0', TOKEN_KEY),
      ...extra,
    })
    return 'ok'
  }),
)
app.use(
  '/session',
  eventHandler(async (event) => (await getUserSession(event)).provider),
)
app.use(
  '/force',
  eventHandler(async (event) => (await refreshUserSession(event)) && 'ok'),
)
app.use('/api/_auth/refresh', refreshHandler)
app.use(
  '/prepare',
  eventHandler(async (event) => {
    const session = await useAuthSession(event)
    await session.update({ state: 'state', codeVerifier: 'verifier', redirect: 'https://app/' })
    return 'ok'
  }),
)
app.use(callbackHandler)
const handle = toWebHandler(app)

const cookieOf = (res: Response, name: string) =>
  res.headers
    .getSetCookie()
    .filter((cookie) => cookie.startsWith(`${name}=`))
    .at(-1)!
    .split(';')[0]!

async function signIn(extra: Stored, provider = 'tabi-guide') {
  seed = { provider, extra }
  return cookieOf(await handle(new Request('http://localhost/signin')), 'nuxt-oidc-auth')
}

const call = (path: string, cookie: string, method = 'GET') =>
  handle(new Request(`http://localhost${path}`, { headers: { cookie }, method }))

const stored = () => [...mocks.storage.values()][0]

async function keypair() {
  const { encryptedPrivateKey, publicKeyJWK, jkt } = await generateDPoPKeypair(TOKEN_KEY)
  return {
    dpopEncryptedPrivateKey: encryptedPrivateKey,
    dpopPublicKeyJWK: publicKeyJWK,
    dpopJkt: jkt,
  }
}

const sentProof = (index = 0) => mocks.fetch.mock.calls[index]![1].headers.DPoP as string

async function verifyProof(proof: string) {
  const { jwk, typ, alg } = decodeProtectedHeader(proof)
  const { payload } = await jwtVerify(proof, await importJWK(jwk!, 'ES256'))
  expect({ typ, alg }).toEqual({ typ: 'dpop+jwt', alg: 'ES256' })
  expect(jwk).not.toHaveProperty('d')
  return { payload, jkt: await calculateJwkThumbprint(jwk!) }
}

describe('dpop refresh', () => {
  beforeEach(() => {
    issued = 0
    mocks.storage.clear()
    mocks.fetch.mockReset().mockImplementation(issueTokens)
    mocks.config.oidc = {
      session: { missingPersistentSession: 'warn', maxAge: 3600 },
      providers: Object.fromEntries(
        PROVIDERS.map((key) => [
          key,
          {
            clientId: 'client',
            clientSecret: 'unused',
            baseUrl: 'https://op.example.com',
            redirectUri: 'https://app/',
            authenticationScheme: 'none',
            authorizationUrl: 'https://op.example.com/connect/authorize',
            tokenUrl: `${TOKEN_URL}?ignored=1`,
            userInfoUrl: '',
            dpopEnabled: key !== 'lifefinder',
          },
        ]),
      ),
    }
  })

  it.each([
    ['/session', 'GET'],
    ['/force', 'GET'],
    ['/api/_auth/refresh', 'POST'],
  ])('sends a proof without ath and keeps the keypair (%s)', async (path, method) => {
    const keys = await keypair()
    const cookie = await signIn({ ...keys, singleSignOutId: 'sso' })

    expect((await call(path, cookie, method)).status).toBe(200)

    const { payload, jkt } = await verifyProof(sentProof())
    expect(jkt).toBe(keys.dpopJkt)
    expect(payload).toEqual({
      jti: expect.any(String),
      htm: 'POST',
      htu: TOKEN_URL,
      iat: expect.any(Number),
    })
    expect(stored()).toMatchObject({ ...keys, singleSignOutId: 'sso' })
    expect(await decryptToken(stored().refreshToken, TOKEN_KEY)).toMatch(/^refresh-[12]$/)
  })

  it('refreshes repeatedly with the same key and a fresh jti', async () => {
    const keys = await keypair()
    const cookie = await signIn(keys)

    await call('/force', cookie)
    await call('/force', cookie)

    const proofs = await Promise.all([0, 1].map((index) => verifyProof(sentProof(index))))
    expect(proofs.map(({ jkt }) => jkt)).toEqual([keys.dpopJkt, keys.dpopJkt])
    expect(proofs[0]!.payload.jti).not.toBe(proofs[1]!.payload.jti)
    expect(mocks.fetch.mock.calls[1]![1].body.get('refresh_token')).toBe('refresh-1')
    expect(stored()).toMatchObject(keys)
  })

  it('keeps the keypair when refreshes run concurrently', async () => {
    const keys = await keypair()
    const cookie = await signIn(keys)
    let release = () => {}
    const barrier = new Promise<void>((resolve) => (release = resolve))
    mocks.fetch.mockImplementation(async () => {
      await barrier
      return issueTokens()
    })

    const pending = [1, 2, 3].map(() => call('/session', cookie))
    await new Promise((resolve) => setTimeout(resolve, 30))
    release()
    const results = await Promise.all(pending)

    expect(results.map(({ status }) => status)).toEqual([200, 200, 200])
    // The concurrent requests share one refresh, so one proof is sent.
    expect(mocks.fetch).toHaveBeenCalledTimes(1)
    expect((await verifyProof(sentProof())).jkt).toBe(keys.dpopJkt)
    expect(stored()).toMatchObject(keys)
  })

  it('still proves possession after dpopEnabled was switched off', async () => {
    mocks.config.oidc.providers['tabi-guide'].dpopEnabled = false
    const keys = await keypair()

    await call('/session', await signIn(keys))

    expect((await verifyProof(sentProof())).jkt).toBe(keys.dpopJkt)
    expect(stored()).toMatchObject(keys)
  })

  it.each(PROVIDERS)('stays Bearer for a session without a keypair (%s)', async (provider) => {
    await call('/session', await signIn({}, provider))

    expect(mocks.fetch.mock.calls[0]![1].headers).toEqual({})
    expect(Object.keys(stored()).some((key) => key.startsWith('dpop'))).toBe(false)
  })

  it.each(['dpopEncryptedPrivateKey', 'dpopPublicKeyJWK', 'dpopJkt'])(
    'ends the session instead of downgrading when %s is missing',
    async (missing) => {
      const keys: Stored = await keypair()
      delete keys[missing]

      expect((await call('/session', await signIn(keys))).status).toBe(401)
      expect(mocks.fetch).not.toHaveBeenCalled()
      expect(mocks.storage.size).toBe(0)
    },
  )

  it('ends the session when the private key cannot be decrypted', async () => {
    const keys = await keypair()
    const other = await encryptToken('{}', btoa('fedcba9876543210fedcba9876543210'))
    const cookie = await signIn({ ...keys, dpopEncryptedPrivateKey: other })

    expect((await call('/session', cookie)).status).toBe(401)
    expect(mocks.fetch).not.toHaveBeenCalled()
    expect(mocks.storage.size).toBe(0)
  })

  it('drops the keypair with the session and does not retry when the provider refuses', async () => {
    mocks.fetch.mockRejectedValue({ data: { error: 'invalid_dpop_proof' } })

    expect((await call('/session', await signIn(await keypair()))).status).toBe(401)
    expect(mocks.fetch).toHaveBeenCalledTimes(1)
    expect(mocks.storage.size).toBe(0)
  })

  it.each(PROVIDERS)('refreshes with the key of the initial sign-in (%s)', async (provider) => {
    const oidcCookie = cookieOf(await handle(new Request('http://localhost/prepare')), 'oidc')
    const res = await call(`/auth/${provider}/callback?code=code&state=state`, oidcCookie)
    expect(res.status).toBe(302)
    const cookie = cookieOf(res, 'nuxt-oidc-auth')
    const jkt = stored().dpopJkt

    await call('/force', cookie)

    if (provider === 'lifefinder') {
      expect(jkt).toBeUndefined()
      expect(mocks.fetch.mock.calls.map(([, options]) => options.headers)).toEqual([{}, {}])
      return
    }
    const [initial, refreshed] = await Promise.all([0, 1].map((i) => verifyProof(sentProof(i))))
    expect(initial!.jkt).toBe(jkt)
    expect(refreshed!.jkt).toBe(jkt)
    expect(refreshed!.payload.htu).toBe(initial!.payload.htu)
    expect(stored().dpopJkt).toBe(jkt)
  })

  it('replaces the keypair on a new sign-in within the same browser session', async () => {
    const keys = await keypair()
    const cookie = await signIn(keys)
    const oidcCookie = cookieOf(await handle(new Request('http://localhost/prepare')), 'oidc')

    await call('/auth/tabi-guide/callback?code=code&state=state', `${cookie}; ${oidcCookie}`)

    expect(mocks.storage.size).toBe(1)
    expect(stored().dpopJkt).toBe((await verifyProof(sentProof())).jkt)
    expect(stored().dpopJkt).not.toBe(keys.dpopJkt)
  })
})

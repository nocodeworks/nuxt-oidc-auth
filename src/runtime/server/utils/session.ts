import type {
  AuthSession,
  AuthSessionConfig,
  PersistentSession,
  ProviderKeys,
  ProviderSessionConfig,
  UserSession,
} from '../../types'
import type { H3Event, SessionConfig } from 'h3'
import type { OidcProviderConfig } from './provider'
import { useRuntimeConfig } from '#imports'
import { defu } from 'defu'
import { createError, deleteCookie, sendRedirect, useSession } from 'h3'
import { createHooks } from 'hookable'
import { useStorage } from 'nitropack/runtime'
import * as providerPresets from '../../providers'
import { buildHtu, generateDPoPProof } from './dpop'
import { configMerger, refreshAccessToken, useOidcLogger } from './oidc'
import type { RefreshCoordination } from './refresh-lock'
import {
  coordinateRefresh,
  REFRESH_REQUEST_TIMEOUT_MS,
  RefreshLockTimeoutError,
  sameRefreshToken,
} from './refresh-lock'
import { decryptToken, encryptToken } from './security'
import { resolveMissingPersistentSessionMode } from './session-options'

const DEFAULT_SESSION_NAME = 'nuxt-oidc-auth'
let sessionConfig: Pick<SessionConfig, 'name' | 'password'> & AuthSessionConfig
const providerSessionConfigs = {} as Record<ProviderKeys, ProviderSessionConfig>

export type SessionErrorBehavior = 'throw' | 'redirect'

export interface SessionBehaviorOptions {
  errorBehavior?: SessionErrorBehavior
  /**
   * How long this request waits, in milliseconds, for a refresh of the same session that another
   * request holds the lock for. When it runs out the request fails with a `503` whose `data` is
   * `{ refreshInProgress: true }` (see `isRefreshInProgressError`) and the session is kept. The
   * refresh itself keeps running for the other requests.
   * @default REFRESH_LOCK_WAIT_MS (12 s)
   */
  refreshWaitMs?: number
}

/** True for the `503` thrown when a request gave up waiting for a concurrent refresh. */
export function isRefreshInProgressError(error: unknown) {
  const { statusCode, data } = (error ?? {}) as {
    statusCode?: number
    data?: { refreshInProgress?: boolean }
  }
  return statusCode === 503 && data?.refreshInProgress === true
}

export interface SessionHooks {
  /**
   * Called when fetching the session from the API
   */
  fetch: (session: UserSession, event: H3Event) => void | Promise<void>
  /**
   * Called before clearing the session
   */
  clear: (event: H3Event) => void | Promise<void>
  /**
   * Called before refreshing the session
   */
  refresh: (session: UserSession, event: H3Event) => void | Promise<void>
}

export interface LogoutHooks {
  [key: string]: () => void | Promise<void>
}

export async function useAuthSession(event: H3Event, maxAge: number = 300) {
  const session = await useSession<AuthSession>(event, {
    name: 'oidc',
    password: process.env.NUXT_OIDC_AUTH_SESSION_SECRET as string,
    maxAge,
  })
  return session
}

export const sessionHooks = createHooks<SessionHooks>()
export const logoutHooks = createHooks<LogoutHooks>()

/**
 * Set a user session
 * @param event
 * @param data User session data, please only store public information since it can be decoded with API calls
 */
export async function setUserSession(event: H3Event, data: UserSession) {
  const session = await _useSession(event)

  await session.update(defu(data, session.data))

  return session.data
}

export async function clearUserSession(event: H3Event, skipHook: boolean = false) {
  const session = await _useSession(event)
  const sessionId = session.id as string
  let singleSignOutSessionId: string | undefined
  if (session.data.singleSignOut) {
    const persistentSession = (await useStorage('oidc').getItem<PersistentSession>(
      sessionId,
    )) as PersistentSession | null
    singleSignOutSessionId = persistentSession?.singleSignOutId
  }
  await useStorage('oidc').removeItem(sessionId)

  if (!skipHook) {
    await sessionHooks.callHookParallel('clear', event)
  }

  await session.clear()
  deleteCookie(event, sessionConfig?.name || DEFAULT_SESSION_NAME)

  if (singleSignOutSessionId) {
    await logoutHooks.callHookParallel(singleSignOutSessionId)
  } else {
    await logoutHooks.callHookParallel(sessionId)
  }
}

async function handleSessionError(
  event: H3Event,
  message: string,
  options: SessionBehaviorOptions = {},
): Promise<never> {
  if (options.errorBehavior === 'redirect') {
    return (await sendRedirect(event, '/', 302)) as never
  }

  throw createError({
    statusCode: 401,
    message,
  })
}

const PERSIST_ATTEMPTS = 3
const PERSIST_BACKOFF_MS = 100

/**
 * Stores the refreshed tokens, retrying transient storage failures.
 *
 * The refresh token sent to the provider is redeemed at this point. If the write is lost, the
 * stored (redeemed) token is sent again on the next refresh, which rotating providers treat as a
 * replay once their reuse leeway has passed, revoking the whole authorization.
 */
async function storeRefreshedSession(
  sessionId: string,
  value: PersistentSession,
  provider: ProviderKeys,
  logger: ReturnType<typeof useOidcLogger>,
) {
  for (let attempt = 1; ; attempt++) {
    try {
      await useStorage('oidc').setItem<PersistentSession>(sessionId, value)
      if (attempt > 1) {
        logger.info(
          `[${provider}] Stored refreshed tokens on attempt ${attempt}/${PERSIST_ATTEMPTS}`,
        )
      }
      return
    } catch (error) {
      if (attempt >= PERSIST_ATTEMPTS) {
        logger.error(
          `[${provider}] Failed to store refreshed tokens after ${attempt} attempts. The stored refresh token is already redeemed and the next refresh may be rejected as a replay: ${String(error)}`,
        )
        throw error
      }
      logger.warn(
        `[${provider}] Failed to store refreshed tokens (attempt ${attempt}/${PERSIST_ATTEMPTS}), retrying: ${String(error)}`,
      )
      await new Promise((resolve) => setTimeout(resolve, PERSIST_BACKOFF_MS * attempt))
    }
  }
}

/**
 * Writes the refreshed user fields to the session cookie and returns the session, exposing tokens
 * only when configured.
 */
async function completeRefresh(
  event: H3Event,
  session: Awaited<ReturnType<typeof _useSession>>,
  provider: ProviderKeys,
  user: Partial<UserSession>,
  tokens: { accessToken?: string; idToken?: string },
) {
  // Slide the cookie expiry forward by resetting h3's internal createdAt.
  // Without this, h3 computes Expires from the original login timestamp,
  // causing the session cookie to expire even after successful token refresh.
  const sessionName = sessionConfig?.name || DEFAULT_SESSION_NAME
  const rawSession = event.context.sessions?.[sessionName]
  if (rawSession) {
    rawSession.createdAt = Date.now()
  }

  await session.update(defu(user as UserSession, session.data))

  return {
    ...session.data,
    ...(tokens.accessToken &&
      (useRuntimeConfig(event).oidc.providers[provider]?.exposeAccessToken ||
        providerPresets[provider]?.exposeAccessToken) && { accessToken: tokens.accessToken }),
    ...(tokens.idToken &&
      (useRuntimeConfig(event).oidc.providers[provider]?.exposeIdToken ||
        providerPresets[provider]?.exposeIdToken) && { idToken: tokens.idToken }),
  }
}

/**
 * Adopts tokens another request has just refreshed for the same session, without contacting the
 * provider. Only the fields derived from the stored session are updated; optional claims keep the
 * values of the previous refresh.
 */
async function adoptConcurrentRefresh(
  event: H3Event,
  session: Awaited<ReturnType<typeof _useSession>>,
  provider: ProviderKeys,
  persistentSession: PersistentSession,
) {
  const tokenKey = process.env.NUXT_OIDC_TOKEN_KEY as string
  const accessToken = await decryptToken(persistentSession.accessToken, tokenKey)
  const idToken = persistentSession.idToken
    ? await decryptToken(persistentSession.idToken, tokenKey)
    : undefined
  return await completeRefresh(
    event,
    session,
    provider,
    {
      canRefresh: true,
      updatedAt: Math.trunc(new Date(persistentSession.updatedAt).getTime() / 1000),
      expireAt: persistentSession.exp,
    },
    { accessToken, idToken: idToken || undefined },
  )
}

type RefreshOutcome =
  /** This process refreshed with the provider and stored the new tokens. */
  | {
      kind: 'refreshed'
      user: Partial<UserSession>
      tokens: { accessToken?: string; idToken?: string }
    }
  /** Another request (in this or another instance) stored newer tokens. Use them. */
  | { kind: 'adopted'; persistentSession: PersistentSession }
  /** The persistent session disappeared (a concurrent refresh failed and cleared the session). */
  | { kind: 'gone' }
  /**
   * The refresh failed and nothing newer is stored. The leading request cleared the session
   * (`clearedBy`), or only the stored session when it had already answered.
   */
  | { kind: 'failed'; clearedBy?: H3Event }

interface InFlightRefresh {
  /** Settles when the wait for the cross-instance lock is over (taken, not needed, or timed out). */
  coordinated: Promise<unknown>
  outcome: Promise<RefreshOutcome>
}

/**
 * Refreshes that are running in this process, by session id. Requests of one session share the
 * running refresh, so this process sends a refresh token once even when the storage cannot lock
 * (memory and other drivers) and does not poll the redis lock for its own refresh.
 *
 * The shared refresh always waits for the lock with the default timing. A request with a shorter
 * `refreshWaitMs` stops waiting on its own while the refresh goes on for the others.
 */
const inFlightRefreshes = new Map<string, InFlightRefresh>()

/**
 * Waits for the shared refresh. With `waitMs`, gives up (RefreshLockTimeoutError) if the refresh
 * is still waiting for the lock of another instance after that time. Once the lock is settled the
 * request waits for the outcome (the token request itself is bounded by its own timeout).
 */
async function awaitRefresh(refresh: InFlightRefresh, waitMs: number | undefined) {
  if (waitMs !== undefined) {
    let timer: ReturnType<typeof setTimeout> | undefined
    const timedOut = new Promise<'timeout'>((resolve) => {
      timer = setTimeout(() => resolve('timeout'), waitMs)
    })
    try {
      const first = await Promise.race([refresh.coordinated.then(() => 'coordinated'), timedOut])
      if (first === 'timeout') throw new RefreshLockTimeoutError(waitMs)
    } finally {
      clearTimeout(timer)
    }
  }
  return await refresh.outcome
}

/**
 * Ends the session after a failed refresh, from inside the shared refresh while the lock is held.
 * The leading request may have stopped waiting and answered already (session endpoint): then only
 * the stored session is removed, and every request still waiting clears its own cookie.
 */
async function endRefreshedSession(
  event: H3Event,
  sessionId: string,
  logger: ReturnType<typeof useOidcLogger>,
): Promise<RefreshOutcome> {
  if (!event.handled) {
    await clearUserSessionOrCookie(event, logger)
    return { kind: 'failed', clearedBy: event }
  }
  try {
    await useStorage('oidc').removeItem(sessionId)
  } catch (error) {
    logger.error(`Failed to remove the stored session: ${String(error)}`)
  }
  return { kind: 'failed' }
}

/**
 * Clears the session. When the storage is unavailable and clearing fails, deletes the session
 * cookie anyway, so this browser does not keep a session whose stored refresh token is redeemed.
 */
async function clearUserSessionOrCookie(event: H3Event, logger: ReturnType<typeof useOidcLogger>) {
  try {
    await clearUserSession(event)
  } catch (error) {
    logger.error(`Failed to clear the session, deleting the session cookie only: ${String(error)}`)
    await (await _useSession(event)).clear()
    deleteCookie(event, sessionConfig?.name || DEFAULT_SESSION_NAME)
  }
}

export async function refreshUserSession(event: H3Event, options: SessionBehaviorOptions = {}) {
  const session = await _useSession(event)
  const provider = session.data.provider as ProviderKeys
  const sessionId = session.id as string
  const persistentSession = (await useStorage('oidc').getItem<PersistentSession>(
    sessionId,
  )) as PersistentSession | null
  const logger = useOidcLogger()

  if (!session.data.canRefresh || !persistentSession?.refreshToken) {
    await clearUserSession(event)
    return await handleSessionError(
      event,
      `[${provider}] Token refresh failed: No refresh token`,
      options,
    )
  }

  let outcome: RefreshOutcome
  try {
    let refresh = inFlightRefreshes.get(sessionId)
    if (refresh) {
      logger.info(`[${provider}] Joining the token refresh running in this process`)
    } else {
      let coordinated!: () => void
      const started: InFlightRefresh = {
        coordinated: new Promise<void>((resolve) => (coordinated = resolve)),
        outcome: runRefresh(event, sessionId, provider, persistentSession, logger, () =>
          coordinated(),
        ).finally(() => {
          coordinated()
          inFlightRefreshes.delete(sessionId)
        }),
      }
      // A request that stops waiting early does not leave the shared refresh unobserved.
      started.outcome.catch(() => {})
      inFlightRefreshes.set(sessionId, started)
      refresh = started
    }
    outcome = await awaitRefresh(refresh, options.refreshWaitMs)
  } catch (error) {
    if (!(error instanceof RefreshLockTimeoutError)) throw error
    // The concurrent refresh may still succeed; keep the session and let the client retry.
    logger.warn(`[${provider}] ${error.message}`)
    if (options.errorBehavior === 'redirect') {
      return (await sendRedirect(event, '/', 302)) as never
    }
    throw createError({
      statusCode: 503,
      message: `[${provider}] Token refresh in progress`,
      data: { refreshInProgress: true },
    })
  }

  switch (outcome.kind) {
    case 'gone':
      // A concurrent refresh failed and cleared the session: same outcome as failing here.
      await clearUserSessionOrCookie(event, logger)
      return await handleSessionError(
        event,
        `[${provider}] Token refresh failed: No refresh token`,
        options,
      )
    case 'failed':
      if (outcome.clearedBy !== event) await clearUserSessionOrCookie(event, logger)
      return await handleSessionError(event, `[${provider}] Token refresh failed`, options)
    case 'adopted':
      logger.info(`[${provider}] Token already refreshed by a concurrent request`)
      return await adoptConcurrentRefresh(event, session, provider, outcome.persistentSession)
    case 'refreshed':
      return await completeRefresh(event, session, provider, outcome.user, outcome.tokens)
  }
}

/**
 * The refresh shared by the requests of one session in this process. `event` is the request that
 * started it; a failed refresh clears the session through it while the lock is still held.
 */
async function runRefresh(
  event: H3Event,
  sessionId: string,
  provider: ProviderKeys,
  seen: PersistentSession,
  logger: ReturnType<typeof useOidcLogger>,
  onCoordinated: () => void,
): Promise<RefreshOutcome> {
  // Single-flight per session across instances (see ./refresh-lock): send each refresh token at
  // most once.
  const coordination: RefreshCoordination = await coordinateRefresh(sessionId, seen, (error) =>
    logger.warn(`[${provider}] Failed to release the token refresh lock: ${String(error)}`),
  )
  onCoordinated()

  if (coordination.kind === 'gone') return { kind: 'gone' }
  if (coordination.kind === 'refreshed') {
    return { kind: 'adopted', persistentSession: coordination.persistentSession }
  }

  const release = coordination.kind === 'locked' ? coordination.release : async () => {}
  const persistentSession = coordination.kind === 'locked' ? coordination.persistentSession : seen

  try {
    return await refreshWithProvider(event, sessionId, provider, persistentSession, logger)
  } finally {
    // Release only after the refreshed tokens are stored (or the session is cleared), so that
    // waiting requests read the outcome instead of the redeemed refresh token.
    await release()
  }
}

async function refreshWithProvider(
  event: H3Event,
  sessionId: string,
  provider: ProviderKeys,
  persistentSession: PersistentSession,
  logger: ReturnType<typeof useOidcLogger>,
): Promise<RefreshOutcome> {
  // Refresh the access token
  const tokenKey = process.env.NUXT_OIDC_TOKEN_KEY as string
  const refreshToken = await decryptToken(persistentSession.refreshToken!, tokenKey)

  const config = configMerger(
    useRuntimeConfig().oidc.providers[provider] as OidcProviderConfig,
    providerPresets[provider],
  )

  // DPoP (RFC 9449 §5): the refreshed tokens must stay bound to the session's keypair. Whether the
  // session is bound depends on what is stored, not on the current `dpopEnabled` setting.
  // A partially stored keypair fails the refresh instead of silently downgrading to Bearer.
  const { dpopEncryptedPrivateKey, dpopPublicKeyJWK, dpopJkt } = persistentSession

  let tokenRefreshResponse: Awaited<ReturnType<typeof refreshAccessToken>>
  try {
    let dpopProof: string | undefined
    if (dpopEncryptedPrivateKey || dpopPublicKeyJWK || dpopJkt) {
      if (!dpopEncryptedPrivateKey || !dpopPublicKeyJWK || !dpopJkt) {
        throw new Error('Incomplete DPoP keypair in persistent session')
      }
      dpopProof = await generateDPoPProof(dpopEncryptedPrivateKey, dpopPublicKeyJWK, tokenKey, {
        htm: 'POST',
        htu: buildHtu(config.tokenUrl as string),
      })
    }
    // Bounded below the lock TTL, so the holder finishes before another instance can take the
    // lock over and send the same refresh token.
    tokenRefreshResponse = await refreshAccessToken(
      refreshToken,
      config as OidcProviderConfig,
      dpopProof,
      { timeoutMs: REFRESH_REQUEST_TIMEOUT_MS },
    )
  } catch (error) {
    logger.error(`[${provider}] Token refresh failed: ${String(error)}`)
    // A failed refresh does not mean the session is lost: another request (e.g. in an instance
    // that took the lock over) may have stored newer tokens meanwhile. Use them instead of
    // signing the user out. A timed out request (`TokenRequestTimeoutError`) takes the same path:
    // if nothing newer is stored, the stored refresh token may already be redeemed, so the session
    // ends instead of sending that token again after the reuse leeway.
    const latest = (await useStorage('oidc')
      .getItem<PersistentSession>(sessionId)
      .catch(() => null)) as PersistentSession | null
    if (latest?.refreshToken && !sameRefreshToken(persistentSession, latest)) {
      logger.warn(`[${provider}] Using the tokens another request stored after the failed refresh`)
      return { kind: 'adopted', persistentSession: latest }
    }
    return await endRefreshedSession(event, sessionId, logger)
  }

  const { user, tokens, expiresIn, parsedAccessToken } = tokenRefreshResponse

  // Replace the session storage

  const updatedPersistentSession: PersistentSession = {
    createdAt: persistentSession.createdAt,
    updatedAt: new Date(),
    exp: parsedAccessToken.exp || Math.trunc(Date.now() / 1000) + Number.parseInt(expiresIn),
    iat: parsedAccessToken.iat || Math.trunc(Date.now() / 1000),
    accessToken: await encryptToken(tokens.accessToken, tokenKey),
    refreshToken: await encryptToken(tokens.refreshToken, tokenKey),
    ...(tokens.idToken && { idToken: await encryptToken(tokens.idToken, tokenKey) }),
    ...(persistentSession.singleSignOutId && {
      singleSignOutId: persistentSession.singleSignOutId,
    }),
    ...(dpopEncryptedPrivateKey && { dpopEncryptedPrivateKey, dpopPublicKeyJWK, dpopJkt }),
  }

  try {
    await storeRefreshedSession(sessionId, updatedPersistentSession, provider, logger)
  } catch {
    // The stored refresh token is redeemed and the new one is lost: end the session (while the
    // lock is held) instead of leaving a session that would replay the redeemed token later.
    return await endRefreshedSession(event, sessionId, logger)
  }
  const { accessToken: _accessToken, idToken: _idToken, ...userWithoutToken } = user

  return { kind: 'refreshed', user: userWithoutToken, tokens }
}

// Deprecated, please use getUserSession
export async function requireUserSession(event: H3Event, options: SessionBehaviorOptions = {}) {
  return await getUserSession(event, options)
}

export async function getUserSession(event: H3Event, options: SessionBehaviorOptions = {}) {
  const logger = useOidcLogger()
  const session = await _useSession(event)
  const userSession = session.data

  if (Object.keys(userSession).length === 0) {
    return await handleSessionError(event, 'Unauthorized', options)
  }

  const provider = userSession.provider as ProviderKeys

  // Expiration check
  if (providerSessionConfigs[provider]?.expirationCheck) {
    const sessionId = session.id
    let persistentSession: PersistentSession | null = null
    if (userSession.canRefresh) {
      persistentSession = (await useStorage('oidc').getItem<PersistentSession>(
        sessionId as string,
      )) as PersistentSession | null
      if (!persistentSession) {
        const missingPersistentSessionMode = resolveMissingPersistentSessionMode(
          providerSessionConfigs[provider],
          userSession,
        )
        if (missingPersistentSessionMode === 'clear') {
          logger.info('Persistent user session not found, clearing stale session')
          await clearUserSession(event)
          return await handleSessionError(event, 'Session not found', options)
        }

        if (missingPersistentSessionMode === 'warn') {
          logger.warn('Persistent user session not found')
        }
      }
    }

    let expired = true
    if (persistentSession) {
      expired =
        persistentSession?.exp <=
        Math.trunc(Date.now() / 1000) +
          (providerSessionConfigs[provider].expirationThreshold &&
          typeof providerSessionConfigs[provider].expirationThreshold === 'number'
            ? providerSessionConfigs[provider].expirationThreshold
            : 0)
    } else if (userSession) {
      expired =
        userSession?.expireAt <=
        Math.trunc(Date.now() / 1000) +
          (providerSessionConfigs[provider].expirationThreshold &&
          typeof providerSessionConfigs[provider].expirationThreshold === 'number'
            ? providerSessionConfigs[provider].expirationThreshold
            : 0)
    } else {
      throw createError({
        statusCode: 401,
        message: 'Session not found',
      })
    }
    if (expired) {
      logger.info('Session expired')
      // Automatic token refresh
      if (providerSessionConfigs[provider].automaticRefresh) {
        return await refreshUserSession(event, options)
      } else {
        logger.warn('Session expired, automatic refresh disabled')
        await clearUserSession(event)
        return await handleSessionError(event, 'Session expired', options)
      }
    }
  }

  // Expose tokens if configured
  const providerConfig = useRuntimeConfig(event).oidc.providers[provider]
  const exposeAccessToken =
    providerConfig?.exposeAccessToken || providerPresets[provider]?.exposeAccessToken
  const exposeIdToken = providerConfig?.exposeIdToken || providerPresets[provider]?.exposeIdToken

  if (exposeAccessToken || exposeIdToken) {
    const persistentSession = (await useStorage('oidc').getItem<PersistentSession>(
      session.id as string,
    )) as PersistentSession | null
    const tokenKey = process.env.NUXT_OIDC_TOKEN_KEY as string

    if (exposeAccessToken && persistentSession)
      userSession.accessToken = await decryptToken(persistentSession.accessToken, tokenKey)
    if (exposeIdToken && persistentSession?.idToken)
      userSession.idToken = (await decryptToken(persistentSession.idToken, tokenKey)) || undefined
  }
  return userSession
}

/**
 * The user session as stored in the cookie: no storage read, no refresh and no tokens. `expireAt`
 * is the value of the last refresh this browser saw and may be in the past.
 */
export async function getCookieUserSession(event: H3Event) {
  const {
    accessToken: _accessToken,
    idToken: _idToken,
    ...userSession
  } = (await _useSession(event)).data
  return userSession as UserSession
}

export async function getUserSessionId(event: H3Event) {
  return (await _useSession(event)).id as string
}

export async function getSingleSignOutSessionId(event: H3Event) {
  const session = await _useSession(event)
  const persistentSession = (await useStorage('oidc').getItem<PersistentSession>(
    session.id as string,
  )) as PersistentSession | null
  if (session.data.canRefresh && !persistentSession) {
    return undefined
  }
  return persistentSession?.singleSignOutId || (session.id as string)
}

function resolveSessionName(config: AuthSessionConfig | undefined): string {
  const customName = config?.cookieName
  return customName && customName.length > 0 ? customName : DEFAULT_SESSION_NAME
}

function _useSession(event: H3Event) {
  if (!sessionConfig || !Object.keys(providerSessionConfigs).length) {
    const runtimeConfig = useRuntimeConfig(event).oidc
    const config = runtimeConfig.session as AuthSessionConfig
    const missingPersistentSession = config.missingPersistentSession
    // Merge sessionConfig
    const sessionName = resolveSessionName(config)
    sessionConfig = defu(
      { password: process.env.NUXT_OIDC_SESSION_SECRET!, name: sessionName },
      config,
    )
    // Merge providerSessionConfigs
    for (const key of Object.keys(runtimeConfig.providers) as ProviderKeys[]) {
      providerSessionConfigs[key] = defu(
        runtimeConfig.providers[key]?.sessionConfiguration,
        providerPresets[key].sessionConfiguration,
        {
          automaticRefresh: config.automaticRefresh,
          expirationCheck: config.expirationCheck,
          expirationThreshold: config.expirationThreshold,
          missingPersistentSession,
        },
      ) as ProviderSessionConfig
    }
  }
  return useSession<UserSession>(event, sessionConfig)
}

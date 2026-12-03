import type {
  OAuthConfig,
  PersistentSession,
  ProviderKeys,
  TokenRequest,
  TokenRespose,
  Tokens,
  UserSession,
} from '../../types'
import type { H3Event } from 'h3'
import type { OidcProviderConfig } from '../utils/provider'
import type { JwtPayload } from '../utils/security'
import { useRuntimeConfig } from '#imports'
import { deleteCookie, eventHandler, getQuery, getRequestURL, readBody, sendRedirect } from 'h3'
import { useStorage } from 'nitropack/runtime'
import { normalizeURL, parseURL } from 'ufo'
import * as providerPresets from '../../providers'
import { validateConfig } from '../utils/config'
import { textToBase64 } from '../utils/encoding'
import {
  configMerger,
  convertObjectToSnakeCase,
  convertTokenRequestToType,
  oidcErrorHandler,
  useOidcLogger,
} from '../utils/oidc'
import { createProviderFetch } from '../utils/provider'
import { resolveCallbackRedirectUrl } from '../utils/redirect'
import { encryptToken, parseJwtToken, validateToken } from '../utils/security'
import {
  clearUserSession,
  getUserSessionId,
  setUserSession,
  useAuthSession,
} from '../utils/session'
import {
  buildStateErrorRedirectUrl,
  buildStateRetryLoginUrl,
  isRetryState,
} from '../utils/state-retry'
import { buildHtu, computeAth, generateDPoPKeypair, generateDPoPProof, type DPoPKeypair } from '../utils/dpop'

function callbackEventHandler({ onSuccess }: OAuthConfig<UserSession>) {
  const logger = useOidcLogger()
  return eventHandler(async (event: H3Event) => {
    const provider = event.path.split('/')[2] as ProviderKeys
    const runtimeProviderConfig = useRuntimeConfig().oidc.providers[provider] as OidcProviderConfig
    const config = configMerger(runtimeProviderConfig, providerPresets[provider])
    const hasConfiguredCallbackRedirectUrl =
      typeof runtimeProviderConfig?.callbackRedirectUrl === 'string'

    // Create custom fetch instance for this provider
    const customFetch = await createProviderFetch(config)

    const validationResult = validateConfig(config, config.requiredProperties)

    if (!validationResult.valid) {
      logger.error(
        `[${provider}] Missing or empty configuration properties:`,
        validationResult.missingProperties?.join(', '),
      )
      return oidcErrorHandler(event, 'Invalid configuration')
    }

    const session = await useAuthSession(event, config.sessionConfiguration?.maxAuthSessionAge)

    const {
      code,
      state,
      id_token,
      admin_consent,
      error,
      error_description,
    }: {
      code: string
      state: string
      id_token: string
      admin_consent: string
      error: string
      error_description: string
    } = event.method === 'POST' ? await readBody(event) : getQuery(event)

    // Check for admin consent callback
    if (admin_consent) {
      const url = getRequestURL(event)
      return sendRedirect(event, `${url.origin}/auth/${provider}/login`, 200)
    }

    // Verify id_token, if available (hybrid flow)
    if (id_token) {
      const parsedIdToken = parseJwtToken(id_token)
      if (parsedIdToken.nonce !== session.data.nonce) {
        return oidcErrorHandler(event, 'Nonce mismatch')
      }
    }

    // Check for valid callback
    if (!code || (config.state && !state) || error) {
      if (error) {
        logger.error(`[${provider}] ${error}`, error_description && `: ${error_description}`)
      }
      if (!code) {
        return oidcErrorHandler(event, 'Callback failed, missing code')
      }
      return oidcErrorHandler(event, 'Callback failed')
    }

    // Check for valid state (RFC 6749 §10.12). On failure the response is discarded and,
    // once, a new authorization request is started instead of silently dropping the user
    // on `/` (nocodeworks patch, see utils/state-retry.ts).
    if (config.state && state !== session.data.state) {
      const reason = session.data.state ? 'State mismatch' : 'Auth session missing or expired'
      const sessionCallbackRedirectUrl = session.data.callbackRedirectUrl
      await session.clear()
      deleteCookie(event, 'oidc')
      await clearUserSession(event, true)
      if (!isRetryState(state)) {
        logger.warn(`[${provider}] ${reason} - starting a new authorization request (retry 1/1)`)
        return sendRedirect(
          event,
          buildStateRetryLoginUrl(provider, sessionCallbackRedirectUrl),
          302,
        )
      }
      logger.error(`[${provider}] ${reason} after retry - Code:`, 400)
      return sendRedirect(event, buildStateErrorRedirectUrl(config.stateErrorRedirectUrl), 302)
    }

    // Construct request header object
    const headers: HeadersInit = {}

    // Validate if authentication information should be send in header or body
    if (config.authenticationScheme === 'header') {
      const encodedCredentials = textToBase64(`${config.clientId}:${config.clientSecret}`, {
        dataURL: false,
      })
      headers.authorization = `Basic ${encodedCredentials}`
    }

    // Construct form data for token request
    const requestBody: TokenRequest = {
      client_id: config.clientId,
      code,
      grant_type: config.grantType,
      ...(config.redirectUri && { redirect_uri: session.data.redirect || config.redirectUri }),
      ...(config.scopeInTokenRequest && config.scope && { scope: config.scope.join(' ') }),
      ...(config.pkce && { code_verifier: session.data.codeVerifier }),
      ...(config.authenticationScheme &&
        config.authenticationScheme === 'body' && {
          client_secret: normalizeURL(config.clientSecret),
        }),
      ...(config.additionalTokenParameters &&
        convertObjectToSnakeCase(config.additionalTokenParameters)),
    }

    // DPoP (RFC 9449, subissue 013): when enabled, generate a session-scoped ES256
    // keypair on the Nitro server and attach an initial DPoP proof header to the
    // token request. The AS validates the proof, computes the RFC 7638 thumbprint
    // of the proof's `jwk`, and embeds it into the access token as `cnf.jkt`.
    // Resource servers later match this `jkt` against fresh proofs generated by
    // the BFF proxy. Browsers never see the keypair — the private half is AES-GCM
    // encrypted with NUXT_OIDC_TOKEN_KEY and persisted only in Nitro storage.
    let dpopKeypair: DPoPKeypair | undefined
    if (config.dpopEnabled) {
      const dpopTokenKey = process.env.NUXT_OIDC_TOKEN_KEY as string
      if (!dpopTokenKey) {
        return oidcErrorHandler(event, `[${provider}] NUXT_OIDC_TOKEN_KEY is required when dpopEnabled=true`)
      }
      dpopKeypair = await generateDPoPKeypair(dpopTokenKey)
      const dpopProof = await generateDPoPProof(
        dpopKeypair.encryptedPrivateKey,
        dpopKeypair.publicKeyJWK,
        dpopTokenKey,
        { htm: 'POST', htu: buildHtu(config.tokenUrl) },
      )
      ;(headers as Record<string, string>).DPoP = dpopProof
    }

    // Make token request
    let tokenResponse: TokenRespose
    try {
      tokenResponse = await customFetch(config.tokenUrl, {
        method: 'POST',
        headers,
        body: convertTokenRequestToType(requestBody, config.tokenRequestType ?? undefined),
      })
    } catch (error: unknown) {
      // Log ofetch error data to console
      const fetchError = error as {
        data?: { error?: string; error_description?: string; suberror?: string }
      }
      logger.error(
        fetchError?.data
          ? `${fetchError.data.error}: ${fetchError.data.error_description}`
          : String(error),
      )

      // Handle Microsoft consent_required error
      if (fetchError?.data?.suberror === 'consent_required') {
        const consentUrl = `https://login.microsoftonline.com/${parseURL(config.authorizationUrl).pathname.split('/')[1]}/adminconsent?client_id=${config.clientId}`
        return sendRedirect(event, consentUrl, 302)
      }
      return oidcErrorHandler(event, 'Token request failed')
    }

    // Initialize tokens object
    let tokens: Tokens

    // Validate tokens only if audience is matched
    let accessToken: JwtPayload | Record<string, never>
    let idToken: JwtPayload | Record<string, never> | undefined
    if (!tokenResponse.access_token)
      return oidcErrorHandler(event, `[${provider}] No access token found`)
    try {
      accessToken = parseJwtToken(tokenResponse.access_token, !!config.skipAccessTokenParsing)
      idToken = tokenResponse.id_token ? parseJwtToken(tokenResponse.id_token) : undefined
    } catch (error) {
      return oidcErrorHandler(event, `[${provider}] Token parsing failed: ${String(error)}`)
    }
    if (
      [config.audience as string, config.clientId].some(
        (audience) => accessToken.aud?.includes(audience) || idToken?.aud?.includes(audience),
      ) &&
      (config.validateAccessToken || config.validateIdToken)
    ) {
      // Get OIDC configuration
      const openIdConfiguration =
        config.openIdConfiguration && typeof config.openIdConfiguration === 'object'
          ? config.openIdConfiguration
          : typeof config.openIdConfiguration === 'string'
            ? await customFetch(config.openIdConfiguration)
            : await config.openIdConfiguration!(config)
      const validationOptions = {
        jwksUri: openIdConfiguration.jwks_uri as string,
        ...(openIdConfiguration.issuer && { issuer: openIdConfiguration.issuer as string }),
        ...(config.audience && { audience: [config.audience, config.clientId] }),
      }
      try {
        tokens = {
          accessToken: config.validateAccessToken
            ? await validateToken(tokenResponse.access_token, validationOptions)
            : accessToken,
          ...(tokenResponse.refresh_token && { refreshToken: tokenResponse.refresh_token }),
          ...(tokenResponse.id_token && {
            idToken: config.validateIdToken
              ? await validateToken(tokenResponse.id_token, validationOptions)
              : parseJwtToken(tokenResponse.id_token),
          }),
        }
      } catch (error) {
        return oidcErrorHandler(event, `[${provider}] Token validation failed: ${String(error)}`)
      }
    } else {
      logger.info('Skipped token validation')
      tokens = {
        accessToken,
        ...(tokenResponse.refresh_token && { refreshToken: tokenResponse.refresh_token }),
        ...(tokenResponse.id_token && { idToken: parseJwtToken(tokenResponse.id_token) }),
      }
    }

    // Construct user object
    const timestamp = Math.trunc(Date.now() / 1000) // Use seconds instead of milliseconds to align with JWT
    const user: UserSession = {
      canRefresh: !!tokens.refreshToken,
      singleSignOut: !!config.sessionConfiguration?.singleSignOut,
      loggedInAt: timestamp,
      updatedAt: timestamp,
      expireAt: tokens.accessToken.exp || timestamp + useRuntimeConfig().oidc.session.maxAge!,
      provider,
    }

    // Request userinfo
    //
    // RFC 9449 §6.1 (DPoP): when the access token is bound to a keypair via `cnf.jkt`,
    // *every* resource-server request must carry a fresh DPoP proof — including the
    // OIDC UserInfo endpoint. Sending Bearer scheme with a DPoP-bound token, or DPoP
    // scheme without a proof, causes compliant authorization servers (OpenIddict,
    // Auth0, Keycloak with DPoP enforcement) to reject the request as `invalid_token`.
    // The scheme therefore follows the keypair, not `token_type`: an authorization server
    // may report `Bearer` for a token it bound.
    //
    // Before this patch (nocodeworks.6), the userinfo fetch omitted the DPoP proof
    // and the resulting failure was swallowed by the surrounding `try/catch`, leaving
    // `user.userInfo` undefined. Downstream BFF consumers that rely on `user.userInfo`
    // (member-view / tabi-guide-view) therefore silently degraded — see subissue 034.
    try {
      if (config.userInfoUrl) {
        const userInfoHeaders: Record<string, string> = {
          Authorization: `${dpopKeypair ? 'DPoP' : tokenResponse.token_type} ${tokenResponse.access_token}`,
        }
        if (dpopKeypair) {
          const dpopTokenKey = process.env.NUXT_OIDC_TOKEN_KEY as string
          userInfoHeaders.DPoP = await generateDPoPProof(
            dpopKeypair.encryptedPrivateKey,
            dpopKeypair.publicKeyJWK,
            dpopTokenKey,
            {
              htm: 'GET',
              htu: buildHtu(config.userInfoUrl),
              ath: await computeAth(tokenResponse.access_token),
            },
          )
        }
        const userInfoResult = await customFetch(config.userInfoUrl, {
          headers: userInfoHeaders,
        })
        user.userInfo = config.filterUserInfo
          ? Object.fromEntries(
              Object.entries(userInfoResult).filter(([key]) =>
                config.filterUserInfo?.includes(key),
              ),
            )
          : userInfoResult
      }
    } catch (error) {
      logger.warn(`[${provider}] Failed to fetch userinfo`, error)
    }

    // Get user name from access token
    if (config.userNameClaim) {
      user.userName =
        config.userNameClaim in tokens.accessToken
          ? (tokens.accessToken[config.userNameClaim] as string)
          : ''
    }

    // Get optional claims from id token
    if (config.optionalClaims && tokens.idToken) {
      const parsedIdToken = tokens.idToken
      user.claims = {}
      config.optionalClaims.forEach((claim) => {
        if (parsedIdToken[claim]) {
          ;(user.claims as Record<string, unknown>)[claim] = parsedIdToken[claim]
        }
      })
    }

    if (
      tokenResponse.refresh_token
      || config.exposeAccessToken
      || config.exposeIdToken
      || dpopKeypair
    ) {
      const tokenKey = process.env.NUXT_OIDC_TOKEN_KEY as string
      const persistentSession: PersistentSession = {
        createdAt: new Date(),
        updatedAt: new Date(),
        exp: accessToken.exp as number,
        iat: accessToken.iat as number,
        accessToken: await encryptToken(tokenResponse.access_token, tokenKey),
        ...(tokenResponse.refresh_token && {
          refreshToken: await encryptToken(tokenResponse.refresh_token, tokenKey),
        }),
        ...(tokenResponse.id_token && {
          idToken: await encryptToken(tokenResponse.id_token, tokenKey),
        }),
        ...(dpopKeypair && {
          dpopEncryptedPrivateKey: dpopKeypair.encryptedPrivateKey,
          dpopPublicKeyJWK: dpopKeypair.publicKeyJWK,
          dpopJkt: dpopKeypair.jkt,
        }),
      }
      if (
        config.sessionConfiguration?.singleSignOut &&
        config.sessionConfiguration?.singleSignOutIdField &&
        (tokens.accessToken[config.sessionConfiguration.singleSignOutIdField] ||
          tokens.idToken?.[config.sessionConfiguration.singleSignOutIdField])
      ) {
        persistentSession.singleSignOutId = tokens.accessToken.sub || tokens.idToken?.sub
      }
      const userSessionId = await getUserSessionId(event)
      await useStorage('oidc').setItem<PersistentSession>(userSessionId, persistentSession)
    }

    // Capture session-scoped fields BEFORE session.clear() runs.
    // h3's clearSession() deletes context.sessions[name] synchronously, after which
    // session.data returns an empty object (see h3.mjs clearSession + useSession.data getter).
    // Reading session.data.callbackRedirectUrl post-clear therefore always yields undefined,
    // which forced every callback flow to redirect to config.callbackRedirectUrl (default "/"),
    // making the client-supplied `?callbackRedirectUrl=/xxx` login param a no-op.
    // Nocodeworks patch (2026-07-22): capture the value first, then clear.
    const sessionCallbackRedirectUrl = session.data.callbackRedirectUrl
    await session.clear()
    deleteCookie(event, 'oidc')
    return onSuccess(event, {
      user,
      callbackRedirectUrl: resolveCallbackRedirectUrl({
        configuredCallbackRedirectUrl: config.callbackRedirectUrl,
        hasConfiguredCallbackRedirectUrl,
        sessionCallbackRedirectUrl,
      }),
    })
  })
}

export default callbackEventHandler({
  async onSuccess(event, { user, callbackRedirectUrl }) {
    await setUserSession(event, user as UserSession)
    return sendRedirect(event, callbackRedirectUrl || ('/' as string))
  },
})

import type { RefreshTokenRequest, TokenRequest, TokenRespose, UserSession } from '../../types'
import type { H3Event } from 'h3'
import type { OidcProviderConfig } from './provider'
import { createConsola } from 'consola'
import { createDefu } from 'defu'
import { sendRedirect } from 'h3'
import { normalizeURL } from 'ufo'
import { createProviderFetch } from './provider'
import { textToBase64 } from './encoding'
import { parseJwtToken } from './security'
import { clearUserSession } from './session'
import { snakeCase } from './string'

export function useOidcLogger() {
  return createConsola().withDefaults({ tag: 'nuxt-oidc-auth', message: '[nuxt-oidc-auth]:' })
}

// Custom defu config merger to replace default values instead of merging them, except for requiredProperties
export const configMerger = createDefu((obj, key, value) => {
  if (Array.isArray(obj[key]) && Array.isArray(value)) {
    // oxlint-disable-next-line typescript-eslint/no-explicit-any -- defu merger callback requires flexible assignment
    obj[key] = (key === 'requiredProperties' ? [...new Set([...obj[key], ...value])] : value) as any
    return true
  }
})

/** The token endpoint did not answer (headers and body) within the timeout of a refresh. */
export class TokenRequestTimeoutError extends Error {}

function isTimeoutError(error: unknown) {
  const { name, cause } = (error ?? {}) as { name?: string; cause?: { name?: string } }
  return name === 'TimeoutError' || cause?.name === 'TimeoutError'
}

export interface RefreshAccessTokenOptions {
  /**
   * Abort the token request (including reading the response body) after this many milliseconds.
   * The request may still have reached the authorization server and rotated the refresh token.
   */
  timeoutMs?: number
}

export async function refreshAccessToken(
  refreshToken: string,
  config: OidcProviderConfig,
  dpopProof?: string,
  options: RefreshAccessTokenOptions = {},
) {
  const logger = useOidcLogger()
  const customFetch = await createProviderFetch(config)
  // Construct request header object
  const headers: Record<string, string> = {}

  // Validate if authentication information should be send in header or body
  if (config.authenticationScheme === 'header') {
    const encodedCredentials = textToBase64(`${config.clientId}:${config.clientSecret}`, {
      dataURL: false,
    })
    headers.authorization = `Basic ${encodedCredentials}`
  }

  if (dpopProof) {
    headers.DPoP = dpopProof
  }

  // Construct form data for refresh token request
  const requestBody: RefreshTokenRequest = {
    client_id: config.clientId,
    refresh_token: refreshToken,
    grant_type: 'refresh_token',
    ...(config.scopeInTokenRequest &&
      config.scope && {
        scope: config.excludeOfflineScopeFromTokenRequest
          ? config.scope.filter((s) => s !== 'offline_access').join(' ')
          : config.scope.join(' '),
      }),
    ...(config.authenticationScheme === 'body' && {
      client_secret: normalizeURL(config.clientSecret),
    }),
  }
  // Make refresh token request
  let tokenResponse: TokenRespose
  try {
    tokenResponse = await customFetch(config.tokenUrl, {
      method: 'POST',
      headers,
      body: convertTokenRequestToType(requestBody, config.tokenRequestType),
      // A signal instead of ofetch's `timeout`: ofetch stops its timer once the headers arrive,
      // while the signal also bounds reading the body.
      ...(options.timeoutMs && { signal: AbortSignal.timeout(options.timeoutMs) }),
    })
  } catch (error: unknown) {
    if (isTimeoutError(error)) {
      throw new TokenRequestTimeoutError(
        `Token request timed out after ${options.timeoutMs} ms: ${String(error)}`,
      )
    }
    const fetchError = error as { data?: { error?: string; error_description?: string } }
    throw new Error(
      fetchError?.data
        ? `${fetchError.data.error}: ${fetchError.data.error_description}`
        : String(error),
    )
  }

  // Construct tokens object
  const tokens: Record<'refreshToken' | 'accessToken' | 'idToken', string> = {
    refreshToken: tokenResponse.refresh_token || refreshToken,
    accessToken: tokenResponse.access_token,
    idToken: tokenResponse.id_token || '',
  }

  const accessToken = parseJwtToken(tokenResponse.access_token, !!config.skipAccessTokenParsing)

  // Construct user object
  const user: Omit<UserSession, 'provider'> = {
    canRefresh: !!tokens.refreshToken,
    updatedAt: Math.trunc(Date.now() / 1000), // Use seconds instead of milliseconds to align wih JWT
    expireAt: accessToken.exp || Math.trunc(Date.now() / 1000) + 3600, // Fallback 60 min
  }

  // Update optional claims
  if (config.optionalClaims && tokenResponse.id_token) {
    const parsedIdToken = parseJwtToken(tokenResponse.id_token)
    user.claims = {}
    config.optionalClaims.forEach((claim) => {
      if (parsedIdToken[claim]) {
        ;(user.claims as Record<string, unknown>)[claim] = parsedIdToken[claim]
      }
    })
  }

  logger.info('Successfully refreshed token')

  return {
    user,
    tokens,
    expiresIn: tokenResponse.expires_in,
    parsedAccessToken: accessToken,
  }
}

export function generateFormDataRequest(requestValues: RefreshTokenRequest | TokenRequest) {
  const requestBody = new FormData()
  Object.keys(requestValues).forEach((key) => {
    requestBody.append(
      key,
      normalizeURL(requestValues[key as keyof typeof requestValues] as string),
    )
  })
  return requestBody
}

export function generateFormUrlEncodedRequest(requestValues: RefreshTokenRequest | TokenRequest) {
  const requestBody = new URLSearchParams()
  Object.entries(requestValues).forEach((key) => {
    if (typeof key[1] === 'string') requestBody.append(key[0], normalizeURL(key[1]))
  })
  return requestBody
}

export function convertTokenRequestToType(
  requestValues: RefreshTokenRequest | TokenRequest,
  requestType: OidcProviderConfig['tokenRequestType'] = 'form',
) {
  switch (requestType) {
    case 'json':
      return requestValues
    case 'form-urlencoded':
      return generateFormUrlEncodedRequest(requestValues)
    default:
      return generateFormDataRequest(requestValues)
  }
}

export function convertObjectToSnakeCase<T>(object: Record<string, T>) {
  return Object.entries(object).reduce(
    (acc, [key, value]) => {
      acc[snakeCase(key)] = value
      return acc
    },
    {} as Record<string, T>,
  )
}

export async function oidcErrorHandler(event: H3Event, errorText: string, errorCode: number = 500) {
  const logger = useOidcLogger()
  await clearUserSession(event, true)
  logger.error(errorText, '- Code:', errorCode)
  return sendRedirect(event, '/', 302)
}

import { withQuery } from 'ufo'
import { sanitizeCallbackRedirectUrl } from './redirect'
import { generateRandomUrlSafeString } from './security'

/**
 * Recovery from a failed `state` verification on the callback (nocodeworks patch).
 *
 * The callback cannot verify `state` when the auth session cookie (`oidc`) has expired
 * (`sessionConfiguration.maxAuthSessionAge`), is missing, or was overwritten by a sign-in
 * started in another tab. Upstream answers every such failure with a silent redirect to `/`,
 * so a user who has just finished a long flow at the authorization server (sign-up, MFA)
 * lands on the app signed out with no explanation.
 *
 * Instead, the callback starts **one** new authorization request. The failed response is
 * discarded as-is (its `code` is never redeemed), and the retry gets a fresh `state`,
 * PKCE verifier and auth session, so CSRF protection (RFC 6749 §10.12, RFC 9700 §4.7.1)
 * is not weakened. If the retry fails as well, the user is sent to
 * `stateErrorRedirectUrl` with an error code so the app can explain what happened.
 *
 * The "this is the retry" mark is carried in the `state` value itself (a non-secret suffix on
 * the random value) so the loop guard still holds when no cookie survives at all (cookies
 * blocked, auth session cookie rejected). Forging the mark only lets an attacker choose
 * between "start one new sign-in" and "show the error page", both of which are harmless.
 */

/** Query parameter on `/auth/{provider}/login` that marks the automatic retry. */
export const STATE_RETRY_QUERY_PARAM = 'stateRetry'

/** Error code appended to `stateErrorRedirectUrl` when the retry fails as well. */
export const STATE_VERIFICATION_FAILED_ERROR = 'state_verification_failed'

/** Query parameter that carries the error code to `stateErrorRedirectUrl`. */
export const STATE_ERROR_QUERY_PARAM = 'oidcError'

// generateRandomUrlSafeString only emits base64url characters, so '.' cannot occur in it.
const RETRY_STATE_SUFFIX = '.retry'

export function generateState(isRetry: boolean): string {
  const state = generateRandomUrlSafeString()
  return isRetry ? `${state}${RETRY_STATE_SUFFIX}` : state
}

export function isRetryState(state: unknown): boolean {
  return typeof state === 'string' && state.endsWith(RETRY_STATE_SUFFIX)
}

export function isStateRetryRequested(value: unknown): boolean {
  const first = Array.isArray(value) ? value[0] : value
  return first === '1'
}

export function buildStateRetryLoginUrl(provider: string, callbackRedirectUrl?: string): string {
  const safeCallbackRedirectUrl = sanitizeCallbackRedirectUrl(callbackRedirectUrl)
  return withQuery(`/auth/${provider}/login`, {
    [STATE_RETRY_QUERY_PARAM]: '1',
    ...(safeCallbackRedirectUrl && { callbackRedirectUrl: safeCallbackRedirectUrl }),
  })
}

/**
 * @param configured `providers.<provider>.stateErrorRedirectUrl`. Undefined means the module
 * default `/` (the same default as `callbackRedirectUrl`). A configured value must be a local path.
 */
export function buildStateErrorRedirectUrl(configured: string | undefined): string {
  const target = configured === undefined ? '/' : sanitizeCallbackRedirectUrl(configured)
  if (!target) {
    throw new Error(
      `stateErrorRedirectUrl must be a local path starting with '/' (got ${JSON.stringify(configured)}).`,
    )
  }
  return withQuery(target, { [STATE_ERROR_QUERY_PARAM]: STATE_VERIFICATION_FAILED_ERROR })
}

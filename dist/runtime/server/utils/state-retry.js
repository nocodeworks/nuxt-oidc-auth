import { withQuery } from "ufo";
import { sanitizeCallbackRedirectUrl } from "./redirect.js";
import { generateRandomUrlSafeString } from "./security.js";
export const STATE_RETRY_QUERY_PARAM = "stateRetry";
export const STATE_VERIFICATION_FAILED_ERROR = "state_verification_failed";
export const STATE_ERROR_QUERY_PARAM = "oidcError";
const RETRY_STATE_SUFFIX = ".retry";
export function generateState(isRetry) {
  const state = generateRandomUrlSafeString();
  return isRetry ? `${state}${RETRY_STATE_SUFFIX}` : state;
}
export function isRetryState(state) {
  return typeof state === "string" && state.endsWith(RETRY_STATE_SUFFIX);
}
export function isStateRetryRequested(value) {
  const first = Array.isArray(value) ? value[0] : value;
  return first === "1";
}
export function buildStateRetryLoginUrl(provider, callbackRedirectUrl) {
  const safeCallbackRedirectUrl = sanitizeCallbackRedirectUrl(callbackRedirectUrl);
  return withQuery(`/auth/${provider}/login`, {
    [STATE_RETRY_QUERY_PARAM]: "1",
    ...safeCallbackRedirectUrl && { callbackRedirectUrl: safeCallbackRedirectUrl }
  });
}
export function buildStateErrorRedirectUrl(configured) {
  const target = configured === void 0 ? "/" : sanitizeCallbackRedirectUrl(configured);
  if (!target) {
    throw new Error(
      `stateErrorRedirectUrl must be a local path starting with '/' (got ${JSON.stringify(configured)}).`
    );
  }
  return withQuery(target, { [STATE_ERROR_QUERY_PARAM]: STATE_VERIFICATION_FAILED_ERROR });
}

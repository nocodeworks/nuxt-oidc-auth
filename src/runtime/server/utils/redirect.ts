interface ResolveCallbackRedirectUrlOptions {
  configuredCallbackRedirectUrl?: string
  hasConfiguredCallbackRedirectUrl: boolean
  sessionCallbackRedirectUrl?: string
}

// C0 controls, space and DEL. Browsers strip tab/newline from URLs (WHATWG URL), so
// '/<TAB>/evil.com' would become '//evil.com'; reject them anywhere rather than normalize.
// oxlint-disable-next-line no-control-regex -- matching control characters is the point
const CONTROL_OR_SPACE_RE = /[\u0000-\u0020\u007F]/
// Encoded backslash anywhere, or an encoded slash right after the leading '/'.
const ENCODED_SEPARATOR_RE = /%5c|^\/%2f/i
const LOCAL_ORIGIN = 'http://local.invalid'

/**
 * Accepts only a same-origin absolute path ('/path?query#hash'). Rejects (returns undefined):
 * - anything not starting with exactly one '/' (scheme-relative '//host', schemes, relative paths)
 * - any backslash (browsers read '/\host' as '//host'), and its percent-encoded form
 * - control characters or whitespace anywhere
 * - anything that a WHATWG URL parser would resolve to another origin
 * Used for the client-supplied `callbackRedirectUrl` and for `stateErrorRedirectUrl`.
 */
export function sanitizeCallbackRedirectUrl(value: unknown): string | undefined {
  if (typeof value !== 'string') {
    return undefined
  }
  if (
    !value.startsWith('/') ||
    value.startsWith('//') ||
    value.includes('\\') ||
    CONTROL_OR_SPACE_RE.test(value) ||
    ENCODED_SEPARATOR_RE.test(value)
  ) {
    return undefined
  }
  let parsed: URL
  try {
    parsed = new URL(value, LOCAL_ORIGIN)
  } catch {
    return undefined
  }
  if (parsed.origin !== LOCAL_ORIGIN) {
    return undefined
  }
  return value
}

export function resolveCallbackRedirectUrl({
  configuredCallbackRedirectUrl,
  hasConfiguredCallbackRedirectUrl,
  sessionCallbackRedirectUrl,
}: ResolveCallbackRedirectUrlOptions): string {
  if (hasConfiguredCallbackRedirectUrl && configuredCallbackRedirectUrl) {
    return configuredCallbackRedirectUrl
  }

  return (
    sanitizeCallbackRedirectUrl(sessionCallbackRedirectUrl) || configuredCallbackRedirectUrl || '/'
  )
}

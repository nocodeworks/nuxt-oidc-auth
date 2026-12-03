interface ResolveCallbackRedirectUrlOptions {
    configuredCallbackRedirectUrl?: string;
    hasConfiguredCallbackRedirectUrl: boolean;
    sessionCallbackRedirectUrl?: string;
}
/**
 * Accepts only a same-origin absolute path ('/path?query#hash'). Rejects (returns undefined):
 * - anything not starting with exactly one '/' (scheme-relative '//host', schemes, relative paths)
 * - any backslash (browsers read '/\host' as '//host'), and its percent-encoded form
 * - control characters or whitespace anywhere
 * - anything that a WHATWG URL parser would resolve to another origin
 * Used for the client-supplied `callbackRedirectUrl` and for `stateErrorRedirectUrl`.
 */
export declare function sanitizeCallbackRedirectUrl(value: unknown): string | undefined;
export declare function resolveCallbackRedirectUrl({ configuredCallbackRedirectUrl, hasConfiguredCallbackRedirectUrl, sessionCallbackRedirectUrl, }: ResolveCallbackRedirectUrlOptions): string;
export {};

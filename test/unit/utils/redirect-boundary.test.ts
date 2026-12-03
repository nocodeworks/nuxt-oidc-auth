/**
 * Open redirect boundary for sanitizeCallbackRedirectUrl (nocodeworks patch).
 * Only a same-origin absolute path passes. Everything a browser could resolve to another
 * origin is rejected, and the caller falls back to the provider's callbackRedirectUrl.
 */
import { describe, expect, it } from 'vitest'
import {
  resolveCallbackRedirectUrl,
  sanitizeCallbackRedirectUrl,
} from '../../../src/runtime/server/utils/redirect'

const rejected = [
  ['backslash after slash', '/\\evil.com'],
  ['double backslash', '\\\\evil.com'],
  ['leading backslash', '\\evil.com'],
  ['slash backslash slash', '/\\/evil.com'],
  ['backslash in path', '/ok\\..\\evil'],
  ['scheme-relative', '//evil.com'],
  ['triple slash', '///evil.com'],
  ['encoded backslash', '/%5Cevil.com'],
  ['encoded backslash lower case', '/%5cevil.com'],
  ['encoded slash after root', '/%2Fevil.com'],
  ['encoded slash after root lower case', '/%2fevil.com'],
  ['tab between slashes', '/\t/evil.com'],
  ['newline between slashes', '/\n/evil.com'],
  ['carriage return between slashes', '/\r/evil.com'],
  ['leading tab', '\t/evil.com'],
  ['leading space', ' /ok'],
  ['space in path', '/ok path'],
  ['NUL', '/ok\u0000'],
  ['DEL', '/ok\u007F'],
  ['https scheme', 'https://evil.com'],
  ['javascript scheme', 'javascript:alert(1)'],
  ['data scheme', 'data:text/html,x'],
  ['relative path', 'ok/path'],
  ['empty', ''],
] as const

const accepted = [
  '/',
  '/ok/path?x=1',
  '/ok/path?x=1#section',
  '/private/onboarding',
  '/search?q=%E6%97%85',
  '/ok/%2Fencoded-later',
  '/signin?reason=session-expired',
]

describe('sanitizeCallbackRedirectUrl boundary', () => {
  it.each(rejected)('rejects %s', (_, value) => {
    expect(sanitizeCallbackRedirectUrl(value)).toBeUndefined()
  })

  it.each(accepted)('accepts %s', (value) => {
    expect(sanitizeCallbackRedirectUrl(value)).toBe(value)
  })

  it('rejects non-string values', () => {
    expect(sanitizeCallbackRedirectUrl(undefined)).toBeUndefined()
    expect(sanitizeCallbackRedirectUrl(['/ok'])).toBeUndefined()
    expect(sanitizeCallbackRedirectUrl(1)).toBeUndefined()
  })

  it.each(rejected)('falls back to the configured callbackRedirectUrl for %s', (_, value) => {
    expect(
      resolveCallbackRedirectUrl({
        configuredCallbackRedirectUrl: '/home',
        hasConfiguredCallbackRedirectUrl: false,
        sessionCallbackRedirectUrl: value,
      }),
    ).toBe('/home')
  })
})

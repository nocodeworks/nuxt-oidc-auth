/**
 * useOidcAuth().fetch()
 *
 * A failed request to /api/_auth/session (network, 5xx) says nothing about the session, so the
 * previous session state is kept instead of being replaced by `undefined` ("signed out"), which
 * would make the auth middleware start a new sign-in.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest'
import { computed, ref } from 'vue'

const mocks = vi.hoisted(() => ({
  request: vi.fn<(url: string, options: unknown) => Promise<unknown>>(),
  state: undefined as unknown,
}))

vi.mock('#imports', () => ({
  computed,
  navigateTo: vi.fn<() => Promise<void>>(),
  useRequestEvent: () => null,
  useRequestFetch: () => mocks.request,
  useRuntimeConfig: () => ({ app: { baseURL: '/' } }),
  useState: () => mocks.state,
}))

const { useOidcAuth } = await import('../../../src/runtime/composables/oidcAuth')

const signedIn = { provider: 'tabi-guide', canRefresh: true, expireAt: 1_000, updatedAt: 900 }

describe('useOidcAuth().fetch()', () => {
  beforeEach(() => {
    mocks.request.mockReset()
    mocks.state = ref<unknown>(undefined)
  })

  it('stores the session the endpoint returns', async () => {
    mocks.request.mockResolvedValue(signedIn)
    const { fetch, user, loggedIn } = useOidcAuth()

    await fetch()

    expect(mocks.request).toHaveBeenCalledWith('/api/_auth/session', expect.anything())
    expect(user.value).toEqual(signedIn)
    expect(loggedIn.value).toBe(true)
  })

  it.each([
    ['a network error', new TypeError('fetch failed')],
    ['a 5xx answer', Object.assign(new Error('[GET] "/api/_auth/session": 502'), { status: 502 })],
  ])('keeps the previous session on %s', async (_, error) => {
    const { fetch, user, loggedIn } = useOidcAuth()
    mocks.request.mockResolvedValueOnce(signedIn)
    await fetch()

    mocks.request.mockRejectedValueOnce(error)
    await expect(fetch()).resolves.toBeUndefined()

    expect(user.value).toEqual(signedIn)
    expect(loggedIn.value).toBe(true)
  })

  it('still reports signed out when the endpoint answers an empty session', async () => {
    const { fetch, loggedIn } = useOidcAuth()
    mocks.request.mockResolvedValueOnce(signedIn)
    await fetch()

    mocks.request.mockResolvedValueOnce({})
    await fetch()

    expect(loggedIn.value).toBe(false)
  })
})
